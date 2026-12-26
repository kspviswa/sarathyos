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

func TestShippedTemplatesRegisterAndNeedAGrant(t *testing.T) {
	reg := registry.New()
	set, err := RegisterTemplates(reg, []string{"/ws"}, DefaultTemplates())
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(set.Names(), " "); got != "git.diff git.status pytest.path" {
		t.Fatalf("templates = %s", got)
	}
	for _, name := range set.Names() {
		c, ok := reg.Get(CapabilityPrefix + name)
		if !ok || c.Kind != registry.KindJob || c.Risk != registry.RiskAsk {
			t.Errorf("%s registered as %+v; each can execute repository-controlled code, so none may be auto", name, c)
		}
	}
}

func TestArgumentSchemasRefuseOptionAndPathspecInjection(t *testing.T) {
	reg := registry.New()
	if _, err := RegisterTemplates(reg, []string{"/ws"}, DefaultTemplates()); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		capability string
		args       map[string]any
		ok         bool
	}{
		{"run.git.status", nil, true},
		{"run.git.status", map[string]any{"cmd": "id"}, false},
		{"run.git.diff", map[string]any{"staged": true, "path": "src/a b.go"}, true},
		{"run.git.diff", map[string]any{"path": "--output=/tmp/x"}, false},
		{"run.git.diff", map[string]any{"path": ":(top)secrets"}, false},
		{"run.git.diff", map[string]any{"path": "/etc/passwd"}, false},
		{"run.pytest.path", nil, false},
		{"run.pytest.path", map[string]any{"path": "-pevil"}, false},
		{"run.pytest.path", map[string]any{"path": "tests"}, true},
	} {
		if err := reg.ValidateArgs(tc.capability, tc.args); (err == nil) != tc.ok {
			t.Errorf("%s %v: err = %v, want ok=%v", tc.capability, tc.args, err, tc.ok)
		}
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
