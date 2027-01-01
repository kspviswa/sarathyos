package jobs

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"sarathyos/sc/internal/folders"
)

// sandboxExec is deprecated by Apple but still what the system's own tools and
// other coding agents use. An absolute path, so PATH cannot substitute it.
const sandboxExec = "/usr/bin/sandbox-exec"

// SandboxAvailable reports whether jobs can be confined here. Checked once.
var SandboxAvailable = sync.OnceValue(func() error { return checkSandbox(sandboxArgv) })

// baseRules come first; in this language the last matching rule wins, except that a
// rule for a named operation beats one for a group such as file-read*. Reads are
// therefore always spelled file-read-data.
//
// Blocking files is not enough. launchd, Apple events and other programs' sockets
// would each run something outside the sandbox on request, so system services are
// refused unless listed.
const baseRules = `(version 1)
(allow default)
(deny mach-lookup)
(allow mach-lookup
  (global-name "com.apple.system.opendirectoryd.libinfo")
  (global-name "com.apple.system.notification_center")
  (global-name "com.apple.system.logger")
  (global-name "com.apple.logd")
  (global-name "com.apple.trustd")
  (global-name "com.apple.trustd.agent")
  (global-name "com.apple.SystemConfiguration.configd")
  (global-name "com.apple.SystemConfiguration.DNSConfiguration")
  (global-name "com.apple.dnssd.service"))
(deny job-creation)
(deny appleevent-send)
(deny signal)
(allow signal (target same-sandbox))
(deny process-info* (target others))
(allow process-info* (target same-sandbox))
(deny file-write*)
(deny file-read-data (subpath "/Users") (subpath "/Volumes") (subpath "/private/tmp") (subpath "/private/var/folders"))
(deny network-outbound (remote unix-socket))
(allow network-outbound (literal "/private/var/run/mDNSResponder"))
`

// protectedRules keep a job from planting something that runs later, outside the
// sandbox, when the owner uses git, an editor or a coding agent in the workspace.
// .git itself cannot be created or renamed: that would swap in a prepared one.
const protectedRules = `(deny file-write*
  (regex #"/\.[gG][iI][tT]$")
  (regex #"/\.[gG][iI][tT]/(.*/)?([hH][oO][oO][kK][sS]|[cC][oO][nN][fF][iI][gG]|[cC][oO][nN][fF][iI][gG]\.[wW][oO][rR][kK][tT][rR][eE][eE]|[cC][oO][mM][mM][oO][nN][dD][iI][rR]|[gG][iI][tT][dD][iI][rR])(/|$)")
  (regex #"/\.([cC][lL][aA][uU][dD][eE]|[cC][oO][dD][eE][xX]|[oO][pP][eE][nN][cC][oO][dD][eE]|[vV][sS][cC][oO][dD][eE]|[iI][dD][eE][aA])(/|$)")
  (regex #"/(\.[mM][cC][pP]\.[jJ][sS][oO][nN]|\.[eE][nN][vV][rR][cC]|[oO][pP][eE][nN][cC][oO][dD][eE]\.[jJ][sS][oO][nN][cC]?)$"))
`

// sandboxArgv wraps c. Paths travel as parameters, never as rule text, so a
// folder name cannot add a rule.
func sandboxArgv(c Command, program, tmp string) ([]string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	if home, err = filepath.EvalSymlinks(home); err != nil {
		return nil, err
	}
	var rules strings.Builder
	rules.WriteString(baseRules)
	var params []string
	rule := func(format, path string) {
		name := fmt.Sprintf("P%d", len(params)/2)
		params = append(params, "-D", name+"="+path)
		fmt.Fprintf(&rules, format+"\n", `(param "`+name+`")`)
	}

	files, dirs := programReads(program)
	for _, f := range files {
		rule("(allow file-read-data (literal %s))", f)
	}
	for _, r := range c.Sandbox.Reads {
		dirs = append(dirs, filepath.Join(home, r))
	}
	for _, d := range dirs {
		rule("(allow file-read-data (subpath %s))", d)
	}
	for _, d := range []string{c.Dir, tmp} {
		rule("(allow file-read-data file-write* (subpath %s))", d)
	}
	rules.WriteString(`(allow file-write* (literal "/dev/null") (literal "/dev/tty") (literal "/dev/dtracehelper"))` + "\n")
	// Scoped to the workspace: a program's own files in its empty home may use
	// these names, and that folder is deleted afterwards.
	rules.WriteString(protectedRules)
	rule("(allow file-write* (subpath %s))", tmp)
	rule("(allow network-outbound (subpath %s))", tmp)
	if l := c.Sandbox.Login; l != nil {
		for _, rel := range l.Link {
			f := filepath.Join(home, rel)
			if real, err := filepath.EvalSymlinks(f); err == nil {
				f = real
			}
			rule("(allow file-read-data file-write* (literal %s))", f)
		}
		if l.Keychain {
			dir := filepath.Join(home, keychains)
			rules.WriteString(`(allow mach-lookup (global-name "com.apple.SecurityServer"))` + "\n")
			rule("(allow file-read-data (subpath %s))", dir)
			rule(`(allow file-write* (require-all (subpath %s) (regex #"/login\.keychain-db[^/]*$")))`, dir)
		}
	}
	switch {
	case c.Sandbox.Loopback && c.Sandbox.ControlPort > 0:
		fmt.Fprintf(&rules, "(deny network-outbound (remote ip \"localhost:%d\"))\n", c.Sandbox.ControlPort)
	case !c.Sandbox.Loopback:
		rules.WriteString("(deny network-outbound (remote ip \"localhost:*\"))\n(deny network-bind)\n")
	}
	for _, h := range c.Sandbox.Hidden {
		if real, err := filepath.EvalSymlinks(h); err == nil {
			h = real
		}
		rule("(deny file-read-data file-read-metadata file-write* (subpath %s))", h)
	}
	for _, x := range c.Sandbox.Excluded {
		rule("(deny file-read-data file-read-metadata file-write* (subpath %s))", x)
		// The rule above follows the name, so moving or cloning a folder above it
		// would bring the contents out under another one.
		for _, parent := range folders.Between(c.Dir, x) {
			rule("(deny file-write-unlink file-clone (literal %s))", parent)
		}
	}

	argv := append([]string{sandboxExec}, params...)
	argv = append(argv, "-p", rules.String(), program)
	return append(argv, c.Argv[1:]...), nil
}
