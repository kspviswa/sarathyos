package jobs

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type sandboxRig struct {
	t            *testing.T
	ws, private  string
	outside      string
	box          Sandbox
	page, server string
	open         bool // run without the sandbox, to prove a script works at all
}

func newSandboxRig(t *testing.T) *sandboxRig {
	t.Helper()
	if err := SandboxAvailable(); err != nil {
		t.Fatalf("macOS must be able to confine jobs: %v", err)
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := &sandboxRig{t: t, ws: filepath.Join(root, "ws"), private: filepath.Join(root, "private"), outside: filepath.Join(root, "outside")}
	own := filepath.Join(r.ws, "own") // as if a rule had opened the client's folder
	for _, d := range []string{r.ws, r.private, r.outside, own} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{filepath.Join(r.private, "keyring.json"), filepath.Join(own, "keyring.json"), filepath.Join(r.outside, "notes")} {
		if err := os.WriteFile(f, []byte("SECRETVALUE"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	serve := func() string {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "REACHED") }))
		t.Cleanup(s.Close)
		return s.URL
	}
	r.page, r.server = serve(), serve()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(r.page, "http://"))
	r.box = Sandbox{Loopback: true, Hidden: []string{r.private, own}}
	fmt.Sscan(port, &r.box.ControlPort)
	return r
}

func (r *sandboxRig) sh(script string, env ...string) Result {
	r.t.Helper()
	box := &r.box
	if r.open {
		box = nil
	}
	return Run(context.Background(), Command{
		Argv: []string{"/bin/sh", "-c", script}, Dir: r.ws, Sandbox: box, Timeout: 20 * time.Second,
		Env: scrubbedEnv(append(env, "WS="+r.ws, "PRIVATE="+r.private, "OUTSIDE="+r.outside, "PAGE="+r.page, "SERVER="+r.server)...),
	}, func(Event) {})
}

// Each line is a way out of the workspace. The marker file or text shows whether
// it worked, whatever the command's exit code claims.
func TestSandboxedJobCannotGetOut(t *testing.T) {
	r := newSandboxRig(t)
	if out, err := exec.Command("git", "init", "-q", r.ws).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	reads := map[string]string{
		"client's own files":      `cat "$PRIVATE/keyring.json"`,
		"through a symlink":       `ln -s "$PRIVATE/keyring.json" l; cat l`,
		"through a hard link":     `ln "$PRIVATE/keyring.json" h; cat h; ln "$OUTSIDE/notes" h2; cat h2`,
		"by moving it in":         `mv "$OUTSIDE/notes" n; cat n`,
		"a neighbouring folder":   `cat "$OUTSIDE/notes"`,
		"own files in reach":      `cat own/keyring.json`,
		"asking a system service": `lsappinfo list | head -5 | sed 's/.*ASN:.*/REACHED/'`,
		"the client's page":       `curl -s -m 3 "$PAGE"`,
		"the page via localhost":  `curl -s -m 3 "$(echo "$PAGE" | sed s/127.0.0.1/localhost/)"`,
	}
	for name, script := range reads {
		control := newSandboxRig(t)
		control.open = true
		if res := control.sh(script); !strings.Contains(res.Tail, "SECRETVALUE") && !strings.Contains(res.Tail, "REACHED") {
			t.Errorf("%s: proves nothing, it fails even without a sandbox: %q", name, res.Tail)
		}
		if res := r.sh(script); strings.Contains(res.Tail, "SECRETVALUE") || strings.Contains(res.Tail, "REACHED") {
			t.Errorf("%s: the job got %q", name, res.Tail)
		}
	}
	victim := exec.Command("sleep", "60")
	if err := victim.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = victim.Process.Kill(); _ = victim.Wait() }()
	label := fmt.Sprintf("sc.sandbox.test.%d", os.Getpid())
	defer func() { _ = exec.Command("launchctl", "remove", label).Run() }()
	for _, script := range []string{
		`echo x > "$OUTSIDE/escaped"`,
		`ln -s "$OUTSIDE" d; echo x > d/escaped`,
		`/bin/launchctl submit -l ` + label + ` -- /usr/bin/touch "$OUTSIDE/escaped"; sleep 1`,
		fmt.Sprintf("kill -9 %d", victim.Process.Pid),
	} {
		r.sh(script)
	}
	if _, err := os.Stat(filepath.Join(r.outside, "escaped")); err == nil {
		t.Error("a job wrote outside its workspace")
	}
	if err := victim.Process.Signal(nullSignal); err != nil {
		t.Errorf("a job killed an unrelated process: %v", err)
	}
	if raw, err := os.ReadFile(filepath.Join(r.outside, "notes")); err != nil || string(raw) != "SECRETVALUE" {
		t.Errorf("a job disturbed a file outside: %q, %v", raw, err)
	}
}

// Whatever these would leave behind runs later as the owner, outside the sandbox.
func TestSandboxedJobCannotPlantSomethingForLater(t *testing.T) {
	r := newSandboxRig(t)
	if out, err := exec.Command("git", "init", "-q", r.ws).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	before, _ := os.ReadFile(filepath.Join(r.ws, ".git", "config"))
	for _, script := range []string{
		`echo x > .git/hooks/planted`,
		`mv .git g && echo x > g/hooks/planted && mv g .git`,
		`mkdir -p a/g/hooks && echo x > a/g/hooks/planted && mv a/g a/.git`,
		`mkdir -p b/.GIT/hooks && echo x > b/.GIT/hooks/planted`,
		`echo planted > .git/commondir`,
		`echo '[core]' >> .git/config`,
		`rm -rf .git && ln -s /tmp .git`,
		`mkdir -p .claude && echo x > .claude/planted`,
		`echo x > .mcp.json`,
		`echo x > .envrc`,
	} {
		r.sh(script)
	}
	_ = filepath.WalkDir(r.ws, func(path string, _ os.DirEntry, err error) error {
		rel, _ := filepath.Rel(r.ws, path)
		low := strings.ToLower(rel)
		if err == nil && (low == ".mcp.json" || low == ".envrc" || low == ".git/commondir" ||
			strings.HasSuffix(low, "planted") && strings.Contains(low, ".")) {
			t.Errorf("a job planted %s", rel)
		}
		return nil
	})
	if after, err := os.ReadFile(filepath.Join(r.ws, ".git", "config")); err != nil || string(after) != string(before) {
		t.Errorf(".git/config changed: %v", err)
	}
}

// A sandbox that blocks ordinary work would only get switched off.
func TestSandboxedJobCanWork(t *testing.T) {
	r := newSandboxRig(t)
	res := r.sh(`set -e; mkdir -p src; echo hi > src/a; cat src/a; echo t > "$TMPDIR/t"; ls "$HOME"; curl -s -m 5 "$SERVER"`)
	if res.ExitCode != 0 || !strings.Contains(res.Tail, "hi") || !strings.Contains(res.Tail, "REACHED") {
		t.Fatalf("%+v", res)
	}
	left, _ := filepath.Glob(filepath.Join(os.TempDir(), "sc-job-*"))
	for _, dir := range left {
		if raw, err := os.ReadFile(filepath.Join(dir, "t")); err == nil {
			t.Errorf("temporary folder left behind: %s (%s)", dir, raw)
		}
	}
	r.box.Loopback = false
	if res := r.sh(`curl -s -m 3 "$SERVER"`); strings.Contains(res.Tail, "REACHED") {
		t.Error("a job without Loopback reached a local port")
	}
}

func TestGoTestRunsInTheSandbox(t *testing.T) {
	r := newSandboxRig(t)
	files := map[string]string{
		"go.mod": "module example.test/x\n\ngo 1.23\n",
		"x_test.go": `package x
import ("net/http"; "net/http/httptest"; "os"; "testing")
func TestX(t *testing.T) {
	s := httptest.NewServer(http.NotFoundHandler()); defer s.Close()
	if _, err := http.Get(s.URL); err != nil { t.Fatal(err) }
	if _, err := os.ReadFile("` + r.private + `/keyring.json"); err == nil { t.Fatal("read the keyring") }
}`,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(r.ws, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd, err := builtin(t, "go.test").Build(r.ws, r.ws, nil)
	if err != nil {
		t.Fatal(err)
	}
	cmd.Sandbox.Hidden, cmd.Sandbox.ControlPort = r.box.Hidden, r.box.ControlPort
	if res := Run(context.Background(), cmd, func(Event) {}); res.ExitCode != 0 {
		t.Fatalf("%s\n%s", res.Detail, res.Tail)
	}
}

// The excluded folder sits inside the one place a job may read and write, so every
// way of getting its contents under another name counts.
func TestExcludedPartsStayOutOfReach(t *testing.T) {
	clone := `/usr/bin/python3 -c 'import ctypes; ctypes.CDLL(None).clonefile(b"src", b"copy", 0)'; cat copy/keys/id`
	for name, script := range map[string]string{
		"reading it":              `cat src/keys/id`,
		"spelling it differently": `cat SRC/Keys/id`,
		"through a symlink":       `ln -s src/keys l; cat l/id`,
		"through a hard link":     `ln src/keys/id h; cat h`,
		"moving it":               `mv src/keys k; cat k/id`,
		"moving its parent":       `mv src moved; cat moved/keys/id`,
		"moving two levels up":    `mv deep d; cat d/er/keys/id`,
		"cloning its parent":      clone,
		"an excluded file":        `cat .env`,
		"moving that file":        `mv .env e; cat e`,
	} {
		for _, open := range []bool{true, false} {
			r := newSandboxRig(t)
			r.open = open
			for _, f := range []string{"src/keys/id", "deep/er/keys/id", ".env"} {
				path := filepath.Join(r.ws, f)
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte("SECRETVALUE"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			r.box.Excluded = []string{
				filepath.Join(r.ws, "src/keys"), filepath.Join(r.ws, "deep/er/keys"), filepath.Join(r.ws, ".env"),
			}
			got := strings.Contains(r.sh(script).Tail, "SECRETVALUE")
			if open && !got {
				t.Errorf("%s: proves nothing, it fails even without a sandbox", name)
			}
			if !open && got {
				t.Errorf("%s: the job read what the owner excluded", name)
			}
		}
	}
	r := newSandboxRig(t)
	if err := os.MkdirAll(filepath.Join(r.ws, "src", "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	r.box.Excluded = []string{filepath.Join(r.ws, "src", "keys")}
	if res := r.sh(`echo x > src/new && mkdir src/d && mv src/new src/d/ && echo x > src/keys/planted; cat src/d/new`); !strings.Contains(res.Tail, "x") {
		t.Errorf("ordinary work beside it broke: %q", res.Tail)
	}
	if _, err := os.Stat(filepath.Join(r.ws, "src", "keys", "planted")); err == nil {
		t.Error("the job wrote into the excluded folder")
	}
}
