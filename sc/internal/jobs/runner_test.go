package jobs

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"sarathyos/sc/internal/registry"
)

// fakeBinary writes a shell script so the runner is tested against a real child
// process without needing git or pytest on the machine.
func fakeBinary(t *testing.T, script string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fake")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

type recorder struct {
	mu     sync.Mutex
	events []Event
}

func (r *recorder) emit(e Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

func (r *recorder) text(kind string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var b strings.Builder
	for _, e := range r.events {
		if e.Kind == kind {
			b.WriteString(e.Data)
		}
	}
	return b.String()
}

func run(t *testing.T, ctx context.Context, script string, timeout time.Duration) (Result, *recorder) {
	t.Helper()
	rec := &recorder{}
	res := Run(ctx, Command{
		Argv: []string{fakeBinary(t, script)}, Dir: t.TempDir(),
		Env: scrubbedEnv(), Timeout: timeout,
	}, rec.emit)
	return res, rec
}

func TestRunReportsTheRealExitCodeAndSeparatesStreams(t *testing.T) {
	res, rec := run(t, context.Background(), "echo out; echo err >&2; exit 7", 10*time.Second)
	if res.ExitCode != 7 || res.Reason != ReasonExited {
		t.Fatalf("result = %+v", res)
	}
	if rec.text(EventStdout) != "out\n" || rec.text(EventStderr) != "err\n" {
		t.Fatalf("events = %+v", rec.events)
	}
	if !strings.Contains(res.Tail, "out\n") || !strings.Contains(res.Tail, "err\n") {
		t.Fatalf("the tail must hold both streams: %q", res.Tail)
	}
}

// A secret in the daemon's environment must not reach a command whose output is
// streamed off the node.
func TestChildEnvironmentIsScrubbed(t *testing.T) {
	const secret = "sc-fixture-secret-value"
	t.Setenv("SC_CONTROL_TOKEN", secret)
	t.Setenv("ANTHROPIC_API_KEY", secret)
	res, rec := run(t, context.Background(), "/usr/bin/env", 10*time.Second)
	if res.ExitCode != 0 {
		t.Fatalf("result = %+v", res)
	}
	if out := rec.text(EventStdout) + res.Tail; strings.Contains(out, secret) {
		t.Fatalf("the child saw a daemon secret:\n%s", out)
	}
	if !strings.Contains(rec.text(EventStdout), "PATH=") {
		t.Fatal("PATH must pass through or no template can find its tools")
	}
}

func TestRelativePathEntriesAreDropped(t *testing.T) {
	if got := absolutePath(".:/usr/bin::bin:/bin"); got != "/usr/bin:/bin" {
		t.Fatalf("PATH = %q: a workspace file could shadow a system binary", got)
	}
}

func TestOutputStreamsWhileTheChildIsStillRunning(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first := make(chan struct{})
	var once sync.Once
	done := make(chan Result, 1)
	bin := fakeBinary(t, "echo early; sleep 30")
	go func() {
		done <- Run(ctx, Command{Argv: []string{bin}, Dir: t.TempDir(), Env: scrubbedEnv(), Timeout: time.Minute},
			func(Event) { once.Do(func() { close(first) }) })
	}()
	select {
	case <-first:
	case <-time.After(10 * time.Second):
		t.Fatal("output was held back until exit")
	}
	cancel()
	if res := <-done; res.Reason != ReasonCanceled {
		t.Fatalf("result = %+v", res)
	}
}

// waitGone fails if pid is still alive: killing only the direct child would
// leave its descendants working in the owner's checkout.
func waitGone(t *testing.T, pidText string) {
	t.Helper()
	pid, err := strconv.Atoi(strings.TrimSpace(pidText))
	if err != nil {
		t.Fatalf("no grandchild pid in %q", pidText)
	}
	for i := 0; i < 100; i++ {
		if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	t.Fatalf("grandchild %d survived", pid)
}

func TestTimeoutKillsTheWholeProcessGroup(t *testing.T) {
	// Long enough that a loaded machine still gets the pid printed first.
	res, rec := run(t, context.Background(), "sleep 60 & echo $!; wait", 3*time.Second)
	if res.Reason != ReasonTimeout || !strings.Contains(res.Detail, "timed out after 3s") {
		t.Fatalf("result = %+v", res)
	}
	waitGone(t, rec.text(EventStdout))
}

func TestBackgroundProcessDoesNotOutliveTheJob(t *testing.T) {
	res, rec := run(t, context.Background(), "sleep 60 >/dev/null 2>&1 & echo $!", 10*time.Second)
	if res.ExitCode != 0 || res.Reason != ReasonExited {
		t.Fatalf("result = %+v", res)
	}
	waitGone(t, rec.text(EventStdout))
}

func TestOutputIsCappedButTheTailAndExitCodeSurvive(t *testing.T) {
	res, rec := run(t, context.Background(),
		`i=0; while [ $i -lt 6000 ]; do echo "line $i ........................................................"; i=$((i+1)); done; echo LAST; exit 3`,
		30*time.Second)
	if res.ExitCode != 3 {
		t.Fatalf("hitting the cap must not kill the job: %+v", res)
	}
	if got := len(rec.text(EventStdout)); got != MaxStreamBytes {
		t.Fatalf("streamed %d bytes, want exactly the %d cap", got, MaxStreamBytes)
	}
	if !res.Truncated || rec.text(EventLog) == "" {
		t.Fatal("truncation must be reported, not silent")
	}
	if len(res.Tail) > TailBytes || !strings.HasSuffix(res.Tail, "LAST\n") {
		t.Fatalf("tail is %d bytes ending %q", len(res.Tail), res.Tail[max(0, len(res.Tail)-20):])
	}
	for _, e := range rec.events {
		if len(e.Data) > EventChunkBytes {
			t.Fatalf("one event carries %d bytes", len(e.Data))
		}
	}
}

func TestChunkingNeverSplitsACharacter(t *testing.T) {
	rec := &recorder{}
	s := &stream{c: &collector{emit: rec.emit}, kind: EventStdout}
	want := strings.Repeat("a", EventChunkBytes-1) + strings.Repeat("é→😀", 10)
	for i := 0; i < len(want); i++ {
		_, _ = s.Write([]byte{want[i]})
		s.c.flush(false, s)
	}
	s.c.flush(true, s)
	if got := rec.text(EventStdout); got != want || !utf8.ValidString(got) {
		t.Fatal("a multi-byte character was cut at a frame boundary")
	}
}

func TestMissingBinaryIsASpawnError(t *testing.T) {
	res := Run(context.Background(), Command{
		Argv: []string{"sc-no-such-binary"}, Dir: t.TempDir(), Timeout: time.Second,
	}, func(Event) {})
	if res.Reason != ReasonSpawnError || res.ExitCode != -1 || !strings.Contains(res.Detail, "not installed") {
		t.Fatalf("result = %+v", res)
	}
}

// ---------------------------------------------------------------- templates

func builtin(t *testing.T, name string) Template {
	t.Helper()
	for _, tpl := range DefaultTemplates() {
		if tpl.Name == name {
			return tpl
		}
	}
	t.Fatalf("no template %s", name)
	return Template{}
}

// allFound pretends every program is installed, so these tests do not depend on
// the machine they run on.
func allFound() map[string]Found {
	out := map[string]Found{}
	for _, sw := range KnownSoftware {
		out[sw.Program] = Found{Name: sw.Name, Path: "/usr/bin/" + sw.Program, Version: "1.2.3"}
	}
	return out
}

func registerAll(t *testing.T, found map[string]Found) *registry.Registry {
	t.Helper()
	reg := registry.New()
	if _, errs := RegisterTemplates(reg, []string{"/ws"}, DefaultTemplates(), found); len(errs) > 0 {
		t.Fatal(errs)
	}
	return reg
}

func TestToolsThatRunInAWorkspaceAlwaysAsk(t *testing.T) {
	for _, c := range registerAll(t, allFound()).List() {
		if c.NeedsWorkspace && c.Risk != registry.RiskAsk {
			t.Errorf("%s is %s; repository-controlled code can run there", c.Name, c.Risk)
		}
		if c.State != registry.StateEnabled || c.Provider == "" {
			t.Errorf("%s: installed but not usable: %+v", c.Name, c)
		}
	}
}

func TestMissingSoftwareLeavesItsToolsUnusable(t *testing.T) {
	found := allFound()
	delete(found, "xcodebuild")
	reg := registerAll(t, found)
	if c, ok := reg.Get("xcode.build"); !ok || c.State == registry.StateEnabled {
		t.Errorf("xcode.build without Xcode: %+v", c)
	}
	if c, _ := reg.Get("git.status"); c.State != registry.StateEnabled {
		t.Errorf("git.status is affected by missing Xcode")
	}
}

// macOS ships a git and an xcodebuild that only print an error until the tools
// are installed.
func TestAProgramThatCannotReportItsVersionIsNotFound(t *testing.T) {
	good := fakeBinary(t, "echo tool version 4.5.6")
	bad := fakeBinary(t, "echo please install me >&2; exit 1")
	found := Detect(context.Background(), []Software{
		{Name: "good", Program: good, args: []string{"--version"}},
		{Name: "bad", Program: bad, args: []string{"--version"}},
		{Name: "gone", Program: "/no/such/program", args: []string{"--version"}},
	})
	if len(found) != 1 || found[good].Version != "4.5.6" {
		t.Fatalf("found = %+v", found)
	}
}

func TestArgumentSchemasRefuseOptionAndPathspecInjection(t *testing.T) {
	reg := registerAll(t, allFound())
	for _, tc := range []struct {
		tool string
		args map[string]any
		ok   bool
	}{
		{"git.status", nil, true},
		{"git.status", map[string]any{"cmd": "id"}, false},
		{"git.diff", map[string]any{"staged": true, "path": "src/a b.go"}, true},
		{"git.diff", map[string]any{"path": "--output=/tmp/x"}, false},
		{"git.diff", map[string]any{"path": ":(top)secrets"}, false},
		{"git.diff", map[string]any{"path": "/etc/passwd"}, false},
		{"git.log", map[string]any{"count": float64(10)}, true},
		{"git.log", map[string]any{"count": 1e9}, false},
		{"pytest.path", nil, false},
		{"pytest.path", map[string]any{"path": "-pevil"}, false},
		{"pytest.path", map[string]any{"path": "tests"}, true},
		{"xcode.build", map[string]any{"scheme": "App", "simulator": "iPhone 17"}, true},
		{"xcode.build", map[string]any{"scheme": "-exec", "simulator": "iPhone 17"}, false},
		{"xcode.build", map[string]any{"scheme": "App", "simulator": "x,OS=1"}, false},
		{"docker.logs", map[string]any{"container": "web", "lines": float64(5)}, true},
		{"docker.logs", map[string]any{"container": "--help", "lines": float64(5)}, false},
		{"service.status", map[string]any{"service": "nginx.service"}, true},
		{"service.status", map[string]any{"service": "a b"}, false},
	} {
		if err := reg.ValidateArgs(tc.tool, tc.args); (err == nil) != tc.ok {
			t.Errorf("%s %v: err = %v, want ok=%v", tc.tool, tc.args, err, tc.ok)
		}
	}
}

func TestXcodeCommandLine(t *testing.T) {
	cmd, err := builtin(t, "xcode.test").Build("/ws", "/ws",
		map[string]any{"scheme": "My App", "simulator": "iPhone 17", "project": "App.xcodeproj"})
	if err != nil {
		t.Fatal(err)
	}
	want := "xcodebuild|test|-project|./App.xcodeproj|-scheme|My App|-destination|platform=iOS Simulator,name=iPhone 17"
	if got := strings.Join(cmd.Argv, "|"); got != want {
		t.Fatalf("argv = %s", got)
	}
}

func TestBuildKeepsPathsInsideTheWorkspace(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ws, outside := filepath.Join(root, "ws"), filepath.Join(root, "outside")
	for _, d := range []string{ws, outside} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(ws, "link")); err != nil {
		t.Fatal(err)
	}
	tpl := builtin(t, "pytest.path")
	for _, bad := range []string{"../outside", "a/../../outside", "link", "link/test_x.py"} {
		if _, err := tpl.Build(ws, ws, map[string]any{"path": bad}); !errors.Is(err, registry.ErrScopeViolation) {
			t.Errorf("path %q: err = %v, want a scope violation", bad, err)
		}
	}
	cmd, err := tpl.Build(ws, ws, map[string]any{"path": "tests; rm -rf $HOME"})
	if err != nil {
		t.Fatal(err)
	}
	if got := cmd.Argv[len(cmd.Argv)-1]; got != "./tests; rm -rf $HOME" || len(cmd.Argv) != 4 {
		t.Fatalf("argv = %q: a value must stay one element", cmd.Argv)
	}
}

func TestOptionalArgumentsAreOmitted(t *testing.T) {
	tpl := builtin(t, "git.diff")
	plain, err := tpl.Build("/ws", "/ws", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(plain.Argv, " "); strings.Contains(got, "--cached") || !strings.HasSuffix(got, " --") {
		t.Fatalf("argv = %q", got)
	}
	full, err := tpl.Build("/ws", "/ws", map[string]any{"staged": true, "path": "a.go"})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(full.Argv, " "); !strings.HasSuffix(got, "--cached -- ./a.go") {
		t.Fatalf("argv = %q", got)
	}
}
