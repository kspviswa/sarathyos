package capabilities

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sarathyos/sc/internal/registry"
)

func workspace(t *testing.T) (string, string) {
	t.Helper()
	root := t.TempDir()
	ws := filepath.Join(root, "ws")
	outside := filepath.Join(root, "private")
	for _, d := range []string{ws, outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return ws, outside
}

func TestFilesReadReadsInsideScope(t *testing.T) {
	ws, _ := workspace(t)
	target := filepath.Join(ws, "hello.txt")
	if err := os.WriteFile(target, []byte("hello sc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := NewFilesRead()
	out, err := a.Invoke(context.Background(),
		registry.Context{Node: "n", Scope: ws}, map[string]any{"path": filepath.Base(target)})
	if err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	doc, _ := out.(map[string]any)
	if doc["content"] != "hello sc\n" {
		t.Fatalf("content = %q", doc["content"])
	}
	if doc["truncated"] != false {
		t.Fatalf("truncated = %v", doc["truncated"])
	}
	if doc["path"] != "hello.txt" {
		t.Fatalf("path = %v: a result must not reveal where the workspace lives", doc["path"])
	}
}

func TestFilesReadRefusesOutsideTheAuthorisedScope(t *testing.T) {
	ws, outside := workspace(t)
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := NewFilesRead()
	_, err := a.Invoke(context.Background(),
		registry.Context{Node: "n", Scope: ws}, map[string]any{"path": "../private/secret.txt"})
	if !errors.Is(err, registry.ErrScopeViolation) {
		t.Fatalf("err = %v, want ErrScopeViolation", err)
	}
}

func TestFilesReadRefusesSymlinkEscape(t *testing.T) {
	ws, outside := workspace(t)
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(ws, "link")
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	a := NewFilesRead()
	_, err := a.Invoke(context.Background(),
		registry.Context{Node: "n", Scope: ws}, map[string]any{"path": "link"})
	if !errors.Is(err, registry.ErrScopeViolation) {
		t.Fatalf("err = %v, want ErrScopeViolation — a symlink out of scope must fail", err)
	}
}

func TestFilesReadMissingFileIsNotFound(t *testing.T) {
	ws, _ := workspace(t)
	a := NewFilesRead()
	_, err := a.Invoke(context.Background(),
		registry.Context{Node: "n", Scope: ws},
		map[string]any{"path": "absent.txt"})
	if !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

func TestFilesReadDirectoryIsInvalid(t *testing.T) {
	ws, _ := workspace(t)
	a := NewFilesRead()
	_, err := a.Invoke(context.Background(),
		registry.Context{Node: "n", Scope: ws}, map[string]any{"path": "."})
	if !errors.Is(err, registry.ErrInvalidArgument) {
		t.Fatalf("err = %v, want ErrInvalidArgument", err)
	}
}

func TestFilesReadTruncatesAndSaysSo(t *testing.T) {
	ws, _ := workspace(t)
	big := strings.Repeat("x", 4096)
	target := filepath.Join(ws, "big.txt")
	if err := os.WriteFile(target, []byte(big), 0o644); err != nil {
		t.Fatal(err)
	}
	a := NewFilesRead()
	out, err := a.Invoke(context.Background(),
		registry.Context{Node: "n", Scope: ws},
		map[string]any{"path": filepath.Base(target), "max_bytes": float64(100)})
	if err != nil {
		t.Fatal(err)
	}
	doc, _ := out.(map[string]any)
	if doc["bytes_read"] != 100 {
		t.Fatalf("bytes_read = %v, want 100", doc["bytes_read"])
	}
	if doc["truncated"] != true {
		t.Fatal("truncated must be reported, never silently implied")
	}
	if doc["size_bytes"] != int64(4096) {
		t.Fatalf("size_bytes = %v, want 4096", doc["size_bytes"])
	}
}

func TestFilesReadRejectsBadArguments(t *testing.T) {
	ws, _ := workspace(t)
	a := NewFilesRead()
	cases := []map[string]any{
		{},
		{"path": ""},
		{"path": 42},
		{"path": "x", "max_bytes": float64(0)},
		{"path": "x", "max_bytes": float64(MaxReadBytes + 1)},
	}
	for i, args := range cases {
		if _, err := a.Invoke(context.Background(),
			registry.Context{Node: "n", Scope: ws}, args); !errors.Is(err, registry.ErrInvalidArgument) {
			t.Fatalf("case %d: err = %v, want ErrInvalidArgument", i, err)
		}
	}
}

func TestFilesWriteWritesInsideScope(t *testing.T) {
	ws, _ := workspace(t)
	target := filepath.Join(ws, "out.txt")
	a := NewFilesWrite()
	out, err := a.Invoke(context.Background(),
		registry.Context{Node: "n", Scope: ws},
		map[string]any{"path": filepath.Base(target), "content": "written"})
	if err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	doc, _ := out.(map[string]any)
	if doc["bytes_written"] != 7 {
		t.Fatalf("bytes_written = %v", doc["bytes_written"])
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "written" {
		t.Fatalf("file = %q", got)
	}
}

func TestFilesWriteAppendAndOverwrite(t *testing.T) {
	ws, _ := workspace(t)
	target := filepath.Join(ws, "out.txt")
	a := NewFilesWrite()
	ctx := registry.Context{Node: "n", Scope: ws}
	if _, err := a.Invoke(context.Background(), ctx, map[string]any{"path": filepath.Base(target), "content": "a", "append": true}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Invoke(context.Background(), ctx, map[string]any{"path": filepath.Base(target), "content": "b", "append": true}); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(target)
	if string(got) != "ab" {
		t.Fatalf("after appends = %q, want %q", got, "ab")
	}
	if _, err := a.Invoke(context.Background(), ctx, map[string]any{"path": filepath.Base(target), "content": "c"}); err != nil {
		t.Fatal(err)
	}
	got, _ = os.ReadFile(target)
	if string(got) != "c" {
		t.Fatalf("after overwrite = %q, want %q", got, "c")
	}
}

func TestFilesWriteRefusesOutsideScope(t *testing.T) {
	ws, outside := workspace(t)
	target := filepath.Join(outside, "evil.txt")
	a := NewFilesWrite()
	_, err := a.Invoke(context.Background(),
		registry.Context{Node: "n", Scope: ws},
		map[string]any{"path": "../private/evil.txt", "content": "x"})
	if !errors.Is(err, registry.ErrScopeViolation) {
		t.Fatalf("err = %v, want ErrScopeViolation", err)
	}
	if _, statErr := os.Stat(target); statErr == nil {
		t.Fatal("nothing may be created outside scope")
	}
}

func TestFilesWriteHonoursMode(t *testing.T) {
	ws, _ := workspace(t)
	target := filepath.Join(ws, "secret.txt")
	a := NewFilesWrite()
	if _, err := a.Invoke(context.Background(),
		registry.Context{Node: "n", Scope: ws},
		map[string]any{"path": filepath.Base(target), "content": "x", "mode": "0600"}); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %04o, want 0600", st.Mode().Perm())
	}
	if _, err := a.Invoke(context.Background(),
		registry.Context{Node: "n", Scope: ws},
		map[string]any{"path": "b.txt", "content": "x", "mode": "0777"}); err == nil {
		t.Fatal("an arbitrary mode must be rejected")
	}
}

func TestSysInfoNeverReturnsEnvironmentValues(t *testing.T) {
	t.Setenv("SC_TEST_SECRET", "hunter2")
	a := NewSysInfo()
	out, err := a.Invoke(context.Background(), registry.Context{Node: "node-a"},
		map[string]any{"include_env": true})
	if err != nil {
		t.Fatal(err)
	}
	doc, _ := out.(map[string]any)
	names, _ := doc["env_names"].([]string)
	found := false
	for _, n := range names {
		if n == "SC_TEST_SECRET" {
			found = true
		}
	}
	if !found {
		t.Fatal("env names should be listed")
	}
	for k, v := range doc {
		if s, ok := v.(string); ok && strings.Contains(s, "hunter2") {
			t.Fatalf("field %q leaked an environment value: %s", k, s)
		}
	}
}

func TestRegisterAllAttachesAdaptersAndEnables(t *testing.T) {
	reg := registry.New()
	scopes := []string{"/tmp/ws"}
	if err := RegisterAll(reg, scopes); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"files.read", "files.write", "sys.info"} {
		c, ok := reg.Get(name)
		if !ok {
			t.Fatalf("%s not registered", name)
		}
		if c.State != registry.StateEnabled {
			t.Fatalf("%s state = %q", name, c.State)
		}
		if _, ok := reg.Adapter(name); !ok {
			t.Fatalf("%s has no adapter", name)
		}
		// files.* require an argument; sys.info does not.
		err := reg.ValidateArgs(name, map[string]any{})
		if name != "sys.info" && err == nil {
			t.Fatalf("%s: missing required arguments should be rejected", name)
		}
		if name == "sys.info" && err != nil {
			t.Fatalf("sys.info takes no arguments and must accept an empty object: %v", err)
		}
	}
	// Risk classes are the ones the spec names, and they are compiled in.
	if c, _ := reg.Get("files.read"); c.Risk != registry.RiskAuto {
		t.Error("files.read must be auto")
	}
	if c, _ := reg.Get("files.write"); c.Risk != registry.RiskAsk {
		t.Error("files.write must be ask")
	}
	if c, _ := reg.Get("files.read"); len(c.Scopes) != 1 || c.Scopes[0] != "/tmp/ws" {
		t.Errorf("files.read scopes = %v", c.Scopes)
	}
}

func TestFileToolsRefuseWhatCouldReachPastTheWorkspace(t *testing.T) {
	ws, outside := workspace(t)
	if err := os.Symlink(filepath.Join(outside, "created.txt"), filepath.Join(ws, "dangling")); err != nil {
		t.Fatal(err)
	}
	write := func(scope, path string) error {
		_, err := NewFilesWrite().Invoke(context.Background(), registry.Context{Node: "n", Scope: scope},
			map[string]any{"path": path, "content": "x"})
		return err
	}
	for _, tc := range []struct {
		scope, path string
		want        error
	}{
		{"", "a.txt", registry.ErrScopeViolation}, // no workspace once meant no limit
		{ws, "/etc/hosts", registry.ErrInvalidArgument},
		{ws, "~/x", registry.ErrInvalidArgument},
		{ws, "dangling", registry.ErrScopeViolation},
		{ws, ".git/config", registry.ErrScopeViolation},
		{ws, "sub/.GIT/hooks/pre-commit", registry.ErrScopeViolation},
	} {
		err := write(tc.scope, tc.path)
		if !errors.Is(err, tc.want) {
			t.Errorf("write %q in %q: err = %v, want %v", tc.path, tc.scope, err, tc.want)
		}
		if err != nil && strings.Contains(err.Error(), filepath.Dir(ws)) {
			t.Errorf("the error reveals a local path: %v", err)
		}
	}
	if _, err := os.Stat(filepath.Join(outside, "created.txt")); err == nil {
		t.Error("a dangling link created a file outside the workspace")
	}
	if err := write(ws, "missing-dir/a.txt"); err == nil || strings.Contains(err.Error(), ws) {
		t.Errorf("err = %v: must fail without revealing a local path", err)
	}
}
