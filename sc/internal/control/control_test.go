package control

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"sarathyos/sc/internal/allowlist"
	"sarathyos/sc/internal/audit"
)

// fakeBackend is a minimal Backend so the surface can be tested without a daemon.
type fakeBackend struct {
	snap     map[string]any
	caps     []map[string]any
	entries  []allowlist.Entry
	grants   []allowlist.Grant
	views    []map[string]any
	jobs     []map[string]any
	services []map[string]any
	approvs  []map[string]any
	logs     []audit.Entry
	paired   bool
	started  bool
}

func (f *fakeBackend) Snapshot() map[string]any       { return f.snap }
func (f *fakeBackend) Capabilities() []map[string]any { return f.caps }
func (f *fakeBackend) Allowlist() []allowlist.Entry   { return f.entries }
func (f *fakeBackend) Grants() []allowlist.Grant      { return f.grants }

// GrantViews mirrors the real engine's local bookkeeping: the wire document plus
// a state the schema cannot carry.
func (f *fakeBackend) GrantViews() []map[string]any {
	out := make([]map[string]any, 0, len(f.grants))
	for _, g := range f.grants {
		doc := g.Document()
		doc["state"] = "active"
		if g.Revoked != nil && *g.Revoked {
			doc["state"] = "revoked"
		}
		out = append(out, doc)
	}
	return out
}
func (f *fakeBackend) Jobs(string) []map[string]any       { return f.jobs }
func (f *fakeBackend) JobTypes() map[string]string        { return map[string]string{"sdd": "not bound"} }
func (f *fakeBackend) Services() []map[string]any         { return f.services }
func (f *fakeBackend) PendingApprovals() []map[string]any { return f.approvs }
func (f *fakeBackend) ProtocolVersion() int               { return 1 }
func (f *fakeBackend) Logs(int) ([]audit.Entry, error)    { return f.logs, nil }
func (f *fakeBackend) ScopeOf(c string, a map[string]any) string {
	if v, ok := a["path"].(string); ok {
		return v
	}
	return ""
}

func (f *fakeBackend) AddAllowlist(entry allowlist.Entry) error {
	f.entries = append(f.entries, entry)
	return nil
}

func (f *fakeBackend) RemoveAllowlist(capability string) error {
	for i, e := range f.entries {
		if e.Capability == capability {
			f.entries = append(f.entries[:i], f.entries[i+1:]...)
			return nil
		}
	}
	return os.ErrNotExist
}

func (f *fakeBackend) AddGrant(g allowlist.Grant) (allowlist.Grant, error) {
	g.ID = "grant-1"
	g.Created = time.Now().UTC().Format(time.RFC3339)
	f.grants = append(f.grants, g)
	f.views = nil
	return g, nil
}

func (f *fakeBackend) RevokeGrant(id string) (allowlist.Grant, error) {
	yes := true
	for i := range f.grants {
		if f.grants[i].ID == id {
			f.grants[i].Revoked = &yes
			return f.grants[i], nil
		}
	}
	return allowlist.Grant{}, os.ErrNotExist
}

func (f *fakeBackend) StartPairing(context.Context) error { f.started = true; return nil }
func (f *fakeBackend) Unpair() error                      { f.paired = false; return nil }

func newTestServer(t *testing.T, token string) (*httptest.Server, *fakeBackend) {
	t.Helper()
	fb := &fakeBackend{
		snap: map[string]any{
			"node": "node-a", "name": "test-node", "state": "ready",
			"connected": true, "paired": true, "version": "0.1.0",
			"policy": map[string]any{"allowlist": 2, "grants_active": 1},
		},
		caps: []map[string]any{
			{"name": "files.read", "version": "1.0.0", "kind": "tool", "risk": "auto", "state": "enabled"},
		},
		entries: []allowlist.Entry{{Capability: "files.read", Scopes: []string{"/ws"}, Enabled: true, Source: "policy"}},
		logs:    []audit.Entry{{TS: "2026-10-02T00:00:00Z", Action: "allow", Outcome: "ok"}},
	}
	s, err := New(fb, Options{Addr: "127.0.0.1:0", Token: token, Version: "0.1.0"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.http.Close() })
	return httptest.NewServer(s.http.Handler), fb
}

func get(t *testing.T, srv *httptest.Server, path, token string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	var out map[string]any
	_ = json.Unmarshal(body, &out)
	return res.StatusCode, out
}

func post(t *testing.T, srv *httptest.Server, path, token string, body any) (int, map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req, err := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw2, _ := io.ReadAll(res.Body)
	var out map[string]any
	_ = json.Unmarshal(raw2, &out)
	return res.StatusCode, out
}

func TestRefusesNonLoopbackBind(t *testing.T) {
	_, err := New(&fakeBackend{}, Options{Addr: "0.0.0.0:17871"})
	if err == nil {
		t.Fatal("binding off-loopback must be refused (spec 8.5)")
	}
	if _, err := New(&fakeBackend{}, Options{Addr: "10.0.0.5:17871"}); err == nil {
		t.Fatal("binding to a routable address must be refused")
	}
	if _, err := New(nil, Options{Addr: "127.0.0.1:1"}); err == nil {
		t.Fatal("a nil backend must be refused")
	}
}

func TestTokenIsEnforced(t *testing.T) {
	srv, _ := newTestServer(t, "sekret")
	if code, body := get(t, srv, "/api/status", ""); code != http.StatusUnauthorized {
		t.Fatalf("no token → %d %v", code, body)
	}
	if code, _ := get(t, srv, "/api/status", "wrong"); code != http.StatusUnauthorized {
		t.Fatalf("bad token → %d", code)
	}
	if code, body := get(t, srv, "/api/status", "sekret"); code != http.StatusOK {
		t.Fatalf("good token → %d %v", code, body)
	}
	// The query form is supported so a browser can load the shell with ?token=.
	if code, _ := get(t, srv, "/api/status?token=sekret", ""); code != http.StatusOK {
		t.Fatal("the token query form should work for the shell UI")
	}
	// And the shell itself is gated too — otherwise the token would be theatre.
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated shell load → %d", res.StatusCode)
	}
}

func TestStatusIncludesControlAddrAndProtocol(t *testing.T) {
	srv, _ := newTestServer(t, "")
	code, body := get(t, srv, "/api/status", "")
	if code != http.StatusOK {
		t.Fatalf("code = %d", code)
	}
	if body["protocol_version"] != float64(1) {
		t.Errorf("protocol_version = %v", body["protocol_version"])
	}
	if _, ok := body["control_addr"]; !ok {
		t.Error("control_addr should be reported")
	}
	if body["node"] != "node-a" {
		t.Errorf("node = %v", body["node"])
	}
}

func TestCapabilitiesAndAllowlistAndGrants(t *testing.T) {
	srv, _ := newTestServer(t, "")
	if code, body := get(t, srv, "/api/capabilities", ""); code != http.StatusOK ||
		len(body["capabilities"].([]any)) != 1 {
		t.Fatalf("capabilities = %d %v", code, body)
	}
	if code, body := get(t, srv, "/api/allowlist", ""); code != http.StatusOK ||
		len(body["allowlist"].([]any)) != 1 {
		t.Fatalf("allowlist = %d %v", code, body)
	}
	if code, body := get(t, srv, "/api/grants", ""); code != http.StatusOK {
		t.Fatalf("grants = %d %v", code, body)
	}
}

func TestAllowlistMutation(t *testing.T) {
	srv, fb := newTestServer(t, "")
	code, body := post(t, srv, "/api/allowlist", "",
		map[string]any{"capability": "files.write", "scopes": []string{"/ws"}})
	if code != http.StatusOK {
		t.Fatalf("code = %d %v", code, body)
	}
	if len(fb.entries) != 2 || fb.entries[1].Source != allowlist.SourceUI {
		t.Fatalf("entries = %+v — the shell is a UI authority and must be labelled as one", fb.entries)
	}
	code, _ = post(t, srv, "/api/allowlist/remove", "", map[string]any{"capability": "files.write"})
	if code != http.StatusOK {
		t.Fatalf("remove code = %d", code)
	}
	if code, _ = post(t, srv, "/api/allowlist/remove", "", map[string]any{"capability": "nope"}); code != http.StatusNotFound {
		t.Fatalf("removing an unknown row → %d, want 404", code)
	}
}

func TestGrantMutation(t *testing.T) {
	srv, fb := newTestServer(t, "")
	code, body := post(t, srv, "/api/grants", "", map[string]any{
		"capability": "files.write", "mode": "time", "ttl": 300,
	})
	if code != http.StatusOK {
		t.Fatalf("code = %d %v", code, body)
	}
	if len(fb.grants) != 1 || fb.grants[0].Source != allowlist.SourceUI {
		t.Fatalf("grants = %+v", fb.grants)
	}
	if code, _ = post(t, srv, "/api/grants/revoke", "", map[string]any{"id": "grant-1"}); code != http.StatusOK {
		t.Fatal("revoke should succeed")
	}
	if fb.grants[0].Revoked == nil || !*fb.grants[0].Revoked {
		t.Fatal("the grant should be marked revoked")
	}
	if code, _ = post(t, srv, "/api/grants/revoke", "", map[string]any{"id": "nope"}); code != http.StatusNotFound {
		t.Fatalf("revoking an unknown grant → %d, want 404", code)
	}
}

func TestUnknownFieldsInRequestsAreRejected(t *testing.T) {
	srv, _ := newTestServer(t, "")
	// A typo in a management request should fail loudly, not silently do nothing.
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/grants",
		strings.NewReader(`{"capability":"files.write","mode":"perpetual","oops":true}`))
	req.Header.Set("Content-Type", "application/json")
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown field → %d, want 400", res.StatusCode)
	}
}

func TestLogsLimitIsBounded(t *testing.T) {
	srv, _ := newTestServer(t, "")
	if code, body := get(t, srv, "/api/logs?limit=-5", ""); code != http.StatusBadRequest {
		t.Fatalf("negative limit → %d %v", code, body)
	}
	if code, body := get(t, srv, "/api/logs?limit=abc", ""); code != http.StatusBadRequest {
		t.Fatalf("non-numeric limit → %d %v", code, body)
	}
	if code, body := get(t, srv, "/api/logs?limit=999999", ""); code != http.StatusOK ||
		len(body["entries"].([]any)) != 1 {
		t.Fatalf("code = %d %v", code, body)
	}
}

func TestJobsServicesApprovalsEndpoints(t *testing.T) {
	srv, _ := newTestServer(t, "")
	for _, path := range []string{"/api/jobs", "/api/services", "/api/approvals", "/api/health"} {
		if code, body := get(t, srv, path, ""); code != http.StatusOK {
			t.Fatalf("%s → %d %v", path, code, body)
		}
	}
}

func TestScopeEndpoint(t *testing.T) {
	srv, _ := newTestServer(t, "")
	code, body := post(t, srv, "/api/scope", "", map[string]any{
		"capability": "files.read", "arguments": map[string]any{"path": "/ws/a.txt"},
	})
	if code != http.StatusOK || body["scope"] != "/ws/a.txt" {
		t.Fatalf("code = %d body = %v", code, body)
	}
}

func TestPairAndUnpair(t *testing.T) {
	srv, fb := newTestServer(t, "")
	if code, _ := post(t, srv, "/api/pair", "", map[string]any{}); code != http.StatusOK {
		t.Fatalf("pair → %d", code)
	}
	if !fb.started {
		t.Fatal("pair should have reached the backend")
	}
	if code, _ := post(t, srv, "/api/unpair", "", map[string]any{}); code != http.StatusOK {
		t.Fatalf("unpair → %d", code)
	}
	if fb.paired {
		t.Fatal("unpair should clear the paired flag")
	}
}

func TestShellAssetsAreServed(t *testing.T) {
	srv, _ := newTestServer(t, "")
	for path, wantType := range map[string]string{
		"/":              "text/html",
		"/index.html":    "text/html",
		"/app.js":        "text/javascript",
		"/styles.css":    "text/css",
		"/assets/app.js": "text/javascript",
	} {
		res, err := srv.Client().Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("%s → %d", path, res.StatusCode)
		}
		if len(body) == 0 {
			t.Fatalf("%s served an empty body", path)
		}
		if ct := res.Header.Get("Content-Type"); !strings.HasPrefix(ct, wantType) {
			t.Fatalf("%s content-type = %q, want %s", path, ct, wantType)
		}
	}
	if code, _ := get(t, srv, "/assets/../go.mod", ""); code == http.StatusOK {
		t.Fatal("path traversal out of the embedded FS must not be served")
	}
}

func TestAssetNamesAreReported(t *testing.T) {
	s, err := New(&fakeBackend{}, Options{Addr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	names := s.AssetNames()
	for _, want := range []string{"app.js", "index.html", "styles.css"} {
		found := false
		for _, n := range names {
			if n == want {
				found = true
			}
		}
		if !found {
			t.Errorf("shell asset %q is missing from the binary (names = %v)", want, names)
		}
	}
}

// Compile-time guard: the fake satisfies the real Backend contract.
var _ Backend = (*fakeBackend)(nil)
