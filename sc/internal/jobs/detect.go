package jobs

import (
	"context"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Software is one program this node knows how to look for. Probes are fixed
// commands that only print a version (docs/DESIGN.md section 2).
type Software struct {
	Name    string
	Program string
	args    []string
}

// Found is a detected program.
type Found struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Version string `json:"version,omitempty"`
}

// KnownSoftware is everything the node probes for at startup. Claude Code, Codex
// and opencode are detected so the owner sees them, but no tool runs them yet:
// that waits for a sandbox (ToDo.md, T2).
var KnownSoftware = []Software{
	{"git", "git", []string{"--version"}},
	{"go", "go", []string{"version"}},
	{"pytest", "pytest", []string{"--version"}},
	{"docker", "docker", []string{"--version"}},
	{"xcode", "xcodebuild", []string{"-version"}},
	{"simulator", "xcrun", nil},
	{"systemd", "systemctl", []string{"--version"}},
	{"claude-code", "claude", []string{"--version"}},
	{"codex", "codex", []string{"--version"}},
	{"opencode", "opencode", []string{"--version"}},
}

const probeTimeout = 5 * time.Second

var versionText = regexp.MustCompile(`\d+(\.\d+)+`)

// Detect runs every probe in parallel and returns what answered, keyed by program.
func Detect(ctx context.Context, list []Software) map[string]Found {
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		out = map[string]Found{}
	)
	for _, sw := range list {
		path, err := exec.LookPath(sw.Program)
		if err != nil {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			f := Found{Name: sw.Name, Path: path}
			if sw.args != nil {
				res := Run(ctx, Command{
					Argv: append([]string{path}, sw.args...), Env: scrubbedEnv(), Timeout: probeTimeout,
				}, func(Event) {})
				// macOS ships stubs for git and xcodebuild that exist and fail until
				// the developer tools are installed, so a path alone proves nothing.
				if res.Reason != ReasonExited || res.ExitCode != 0 {
					return
				}
				f.Version = versionText.FindString(strings.TrimSpace(res.Tail))
			}
			mu.Lock()
			out[sw.Program] = f
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}
