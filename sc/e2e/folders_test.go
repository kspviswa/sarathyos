package e2e

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sarathyos/sc/internal/protocol"
)

// The tests in this file use what the Mac app uses: the local page's API, and the
// way the app starts and stops the client.

func (r *rig) api(method, path string, body any) (int, map[string]any) {
	r.t.Helper()
	raw, _ := json.Marshal(body)
	req, err := http.NewRequest(method, "http://"+r.control+"/api/"+path, bytes.NewReader(raw))
	if err != nil {
		r.t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func (r *rig) stop() {
	_ = r.daemon.Process.Signal(os.Interrupt)
	_ = r.daemon.Wait()
	r.offline()
}

func (r *rig) must(path string, body any) {
	r.t.Helper()
	if code, out := r.api(http.MethodPost, path, body); code != http.StatusOK {
		r.t.Fatalf("%s %v: %d %v", path, body, code, out)
	}
}

func TestFoldersChangeWhileRunningAndStayChanged(t *testing.T) {
	t.Parallel()
	r := ready(t)
	extra := filepath.Join(t.TempDir(), "My Project")
	if err := os.MkdirAll(filepath.Join(extra, "keys"), 0o755); err != nil {
		t.Fatal(err)
	}
	r.write(filepath.Join(extra, "a.txt"), "from the new folder", 0o644)
	r.write(filepath.Join(extra, "keys", "id"), "secret", 0o644)

	r.sc("tools", "on", "files.read")
	r.waitOffer("files.read")
	r.must("folders", map[string]any{"path": extra})
	r.call("before", "files.read", "my-project", map[string]any{"path": "a.txt"})
	r.result("before", protocol.CodeScopeViolation)

	r.sc("tools", "on", "files.read", "--workspace", "app", "--workspace", "my-project")
	r.call("after", "files.read", "my-project", map[string]any{"path": "a.txt"})
	r.result("after", protocol.CodeOK)

	r.must("folders/exclude", map[string]any{"path": filepath.Join(extra, "keys")})
	r.call("kept-out", "files.read", "my-project", map[string]any{"path": "keys/id"})
	r.result("kept-out", protocol.CodeScopeViolation)

	// A change that only lived in memory would be undone by the next restart.
	r.stop()
	r.run()
	r.online()
	r.call("restarted", "files.read", "my-project", map[string]any{"path": "keys/id"})
	r.result("restarted", protocol.CodeScopeViolation)
	r.call("restarted-ok", "files.read", "my-project", map[string]any{"path": "a.txt"})
	r.result("restarted-ok", protocol.CodeOK)

	r.sc("grant", "files.write", "--workspace", "my-project", "--always")
	r.must("folders/remove", map[string]any{"name": "my-project"})
	r.call("gone", "files.read", "my-project", map[string]any{"path": "a.txt"})
	r.result("gone", protocol.CodeNotFound)

	// Sharing it again must not bring back what was allowed before.
	r.must("folders", map[string]any{"path": extra, "name": "my-project"})
	r.call("again", "files.read", "my-project", map[string]any{"path": "a.txt"})
	r.result("again", protocol.CodeScopeViolation)
	if out := r.sc("grants"); strings.Contains(out, "active") {
		t.Errorf("a grant outlived its folder:\n%s", out)
	}
	if log := r.sc("logs", "200"); !strings.Contains(log, "stopped sharing") || !strings.Contains(log, "excluded") {
		t.Errorf("folder changes are not in the audit log:\n%s", log)
	}
}

func TestFoldersThatWouldExposeTooMuchAreRefused(t *testing.T) {
	t.Parallel()
	r := ready(t)
	home, _ := os.UserHomeDir()
	for _, path := range []string{r.dir, filepath.Dir(r.dir), "/", "relative", r.workspace, filepath.Join(r.workspace, "missing")} {
		if code, _ := r.api(http.MethodPost, "folders", map[string]any{"path": path}); code == http.StatusOK {
			t.Errorf("sharing %s was accepted", path)
		}
	}
	for _, path := range []string{home, r.workspace, r.dir} {
		if code, _ := r.api(http.MethodPost, "folders/exclude", map[string]any{"path": path}); code == http.StatusOK {
			t.Errorf("excluding %s was accepted, though it does nothing useful", path)
		}
	}
}

func TestPairingFromThePageNeedsTheOwnersAnswer(t *testing.T) {
	t.Parallel()
	r := setup(t)
	r.run()
	phase := func() string { _, p := r.api(http.MethodGet, "pairing", nil); return p["phase"].(string) }
	code := func() string { _, p := r.api(http.MethodGet, "pairing", nil); c, _ := p["code"].(string); return c }

	r.must("pairing", map[string]any{"gateway": r.g.URL()})
	r.until("a code", func() bool { return code() != "" })
	if !r.g.Wait(soon, func() bool { n, _ := r.g.Node(nodeID); return n.Code == code() }) {
		t.Fatal("the page and the gateway show different codes")
	}
	if status, _ := r.api(http.MethodPost, "pairing/confirm", map[string]any{"code": code(), "same": true}); status == http.StatusOK {
		t.Error("confirmed before the gateway accepted")
	}
	if err := r.g.SetStatus(nodeID, protocol.StatusAccepted); err != nil {
		t.Fatal(err)
	}
	r.until("the question", func() bool { return phase() == "confirm" })
	if out := r.sc("status"); !strings.Contains(out, "unpaired") {
		t.Errorf("trusted the gateway before the owner answered:\n%s", out)
	}
	if status, _ := r.api(http.MethodPost, "pairing/confirm", map[string]any{"code": "XXXX", "same": true}); status == http.StatusOK {
		t.Error("an answer about another code was accepted")
	}
	r.must("pairing/confirm", map[string]any{"code": code(), "same": true})
	r.online()

	// And "no" must leave nothing behind that connects.
	r.must("unpair", map[string]any{})
	r.offline()
	r.must("pairing", map[string]any{"gateway": r.g.URL()})
	r.until("a code", func() bool { return code() != "" })
	_ = r.g.SetStatus(nodeID, protocol.StatusAccepted)
	r.until("the question", func() bool { return phase() == "confirm" })
	r.must("pairing/confirm", map[string]any{"code": code(), "same": false})
	if got := phase(); got != "failed" {
		t.Errorf("after 'no' the page says %s", got)
	}
	if out := r.sc("status"); !strings.Contains(out, "unpaired") {
		t.Errorf("paired although the codes differed:\n%s", out)
	}
}

// The Mac app holds the client's standard input. If the app dies, the client must
// not stay behind with nobody watching it.
func TestClientStopsWithTheProgramThatStartedIt(t *testing.T) {
	t.Parallel()
	r := setup(t)
	if got := strings.TrimSpace(r.sc("address")); got != r.control {
		t.Fatalf("address = %q, want %q", got, r.control)
	}
	c := r.cmd("run", "--stop-with-stdin")
	in, err := c.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	c.Stderr = io.Discard
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Process.Kill() }()
	r.until("the client", func() bool { _, err := r.try("status"); return err == nil })
	_ = in.Close()
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	r.until("it to stop", func() bool {
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("stopped with an error: %v", err)
			}
			return true
		default:
			return false
		}
	})
}

// The folder screen sets a tool and the files it may see in one place, and the gateway
// has to follow at once.
func TestToolModesAndTreeFollowTheOwner(t *testing.T) {
	t.Parallel()
	r := ready(t)
	r.write(filepath.Join(r.workspace, "a.txt"), "hello", 0o644)
	if err := os.MkdirAll(filepath.Join(r.workspace, "src", "keys"), 0o755); err != nil {
		t.Fatal(err)
	}
	mode := func(tool, folder, m string) {
		t.Helper()
		r.must("tools/mode", map[string]any{"name": tool, "workspace": folder, "mode": m})
	}
	mode("files.read", "app", "ask")
	r.call("asks", "files.read", "app", map[string]any{"path": "a.txt"})
	r.sc("approve", r.pending())
	r.result("asks", protocol.CodeOK)

	mode("files.write", "app", "free")
	r.call("free", "files.write", "app", map[string]any{"path": "b.txt", "content": "x"})
	r.result("free", protocol.CodeOK)
	mode("files.write", "app", "off")
	r.call("off", "files.write", "app", map[string]any{"path": "b.txt", "content": "x"})
	r.result("off", protocol.CodeDisabled)

	for _, bad := range []map[string]any{
		{"name": "files.read", "workspace": "nope", "mode": "free"},
		{"name": "files.read", "workspace": "", "mode": "free"},
		{"name": "files.read", "workspace": "app", "mode": "always"},
		{"name": "sys.info", "workspace": "app", "mode": "free"},
	} {
		if code, _ := r.api(http.MethodPost, "tools/mode", bad); code != http.StatusBadRequest {
			t.Errorf("%v was accepted", bad)
		}
	}

	r.must("folders/exclude", map[string]any{"path": filepath.Join(r.workspace, "src", "keys")})
	level := func(rel string) map[string]map[string]any {
		t.Helper()
		code, out := r.api(http.MethodGet, "folders/tree?folder=app&path="+rel, nil)
		if code != http.StatusOK {
			t.Fatalf("tree %q: %v", rel, out)
		}
		byName := map[string]map[string]any{}
		for _, raw := range out["entries"].([]any) {
			e := raw.(map[string]any)
			byName[e["name"].(string)] = e
		}
		return byName
	}
	if top := level(""); top["src"]["part"] != true || top["src"]["out"] != false || top["a.txt"]["out"] != false {
		t.Errorf("top level = %v", top)
	}
	if src := level("src"); src["keys"]["out"] != true {
		t.Errorf("src = %v", src)
	}
	for _, rel := range []string{"..", "../..", "src/../../", "%2Fetc"} {
		if code, _ := r.api(http.MethodGet, "folders/tree?folder=app&path="+rel, nil); code != http.StatusBadRequest {
			t.Errorf("listed %q, outside the shared folder", rel)
		}
	}
}
