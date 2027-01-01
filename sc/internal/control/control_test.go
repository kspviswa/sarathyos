package control

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"sarathyos/sc/internal/audit"
	"sarathyos/sc/internal/core"
)

// fakeBackend records changes so the surface can be tested without a daemon.
type fakeBackend struct {
	changes []string
	source  string
	logs    []audit.Entry
}

func (f *fakeBackend) note(format string, args ...any) error {
	f.changes = append(f.changes, fmt.Sprintf(format, args...))
	return nil
}

func row() []map[string]any { return []map[string]any{{"name": "x"}} }

func (f *fakeBackend) Snapshot() map[string]any           { return map[string]any{"node": "node-a"} }
func (f *fakeBackend) Tools() []map[string]any            { return row() }
func (f *fakeBackend) ToolErrors() []string               { return []string{} }
func (f *fakeBackend) Workspaces() []string               { return []string{"app"} }
func (f *fakeBackend) PendingApprovals() []map[string]any { return row() }
func (f *fakeBackend) Grants() []map[string]any           { return row() }
func (f *fakeBackend) Jobs(string) []map[string]any       { return row() }
func (f *fakeBackend) Services() []map[string]any         { return row() }
func (f *fakeBackend) Logs(int) ([]audit.Entry, error)    { return f.logs, nil }
func (f *fakeBackend) ProtocolVersion() int               { return 2 }
func (f *fakeBackend) SetTool(name string, on bool, ws []string) error {
	if name == "nope" {
		return errors.New("no tool named nope")
	}
	return f.note("tool %s %v %v", name, on, ws)
}
func (f *fakeBackend) SetToolMode(n, ws, m string) error { return f.note("mode %s %s %s", n, ws, m) }
func (f *fakeBackend) SetAgentLogin(n, how string) error { return f.note("agent %s %s", n, how) }
func (f *fakeBackend) Tree(ws, rel string) (map[string]any, error) {
	return map[string]any{"folder": ws, "path": rel}, nil
}
func (f *fakeBackend) Decide(id string, d core.Decision) error {
	f.source = d.Source
	return f.note("decide %s %v %v %v", id, d.Approve, d.For, d.Always)
}
func (f *fakeBackend) AddGrant(tool, ws string, d core.Decision) error {
	return f.note("grant %s %s %v %v", tool, ws, d.For, d.Always)
}
func (f *fakeBackend) RevokeGrant(id string) error { return f.note("revoke %s", id) }
func (f *fakeBackend) Unpair() error               { return f.note("unpair") }
func (f *fakeBackend) Folders() map[string]any     { return map[string]any{"folders": row()} }
func (f *fakeBackend) AddFolder(p, n string) error { return f.note("share %s %s", p, n) }
func (f *fakeBackend) RemoveFolder(n string) error { return f.note("unshare %s", n) }
func (f *fakeBackend) Exclude(p string) error      { return f.note("exclude %s", p) }
func (f *fakeBackend) Include(p string) error      { return f.note("include %s", p) }
func (f *fakeBackend) Pairing() map[string]any     { return map[string]any{"phase": "idle"} }
func (f *fakeBackend) StartPairing(g string) error { return f.note("pair %s", g) }
func (f *fakeBackend) CancelPairing()              { _ = f.note("cancel") }
func (f *fakeBackend) ConfirmPairing(code string, same bool) error {
	return f.note("confirm %s %v", code, same)
}
func (f *fakeBackend) RotateKey() error { return f.note("rotate") }

func newTestServer(t *testing.T, token string) (*httptest.Server, *fakeBackend) {
	t.Helper()
	fb := &fakeBackend{logs: []audit.Entry{{TS: "2026-10-02T00:00:00Z", Action: "allow", Outcome: "ok"}}}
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
	if body["protocol_version"] != float64(2) {
		t.Errorf("protocol_version = %v", body["protocol_version"])
	}
	if _, ok := body["control_addr"]; !ok {
		t.Error("control_addr should be reported")
	}
	if body["node"] != "node-a" {
		t.Errorf("node = %v", body["node"])
	}
}

func TestChangesReachTheDaemonExactly(t *testing.T) {
	readable := map[string]bool{"tools": true, "grants": true, "folders": true, "pairing": true}
	for _, tc := range []struct{ path, body, want string }{
		{"tools", `{"name":"git.log","on":true,"workspaces":["app"]}`, "tool git.log true [app]"},
		{"tools", `{"name":"git.log","on":false}`, "tool git.log false []"},
		{"approvals/decide", `{"id":"a","approve":true}`, "decide a true 0s false"},
		{"approvals/decide", `{"id":"a","approve":true,"for_seconds":60}`, "decide a true 1m0s false"},
		{"approvals/decide", `{"id":"a","approve":true,"always":true}`, "decide a true 0s true"},
		{"approvals/decide", `{"id":"a","approve":false}`, "decide a false 0s false"},
		{"grants", `{"tool":"t","workspace":"app","always":true}`, "grant t app 0s true"},
		{"grants/revoke", `{"id":"g"}`, "revoke g"},
		{"rotate-key", `{}`, "rotate"},
		{"unpair", `{}`, "unpair"},
		{"folders", `{"path":"/p","name":"app"}`, "share /p app"},
		{"folders/remove", `{"name":"app"}`, "unshare app"},
		{"folders/exclude", `{"path":"/p/x"}`, "exclude /p/x"},
		{"folders/include", `{"path":"/p/x"}`, "include /p/x"},
		{"pairing", `{"gateway":"wss://g/ws/sc"}`, "pair wss://g/ws/sc"},
		{"pairing/confirm", `{"code":"C","same":true}`, "confirm C true"},
		{"pairing/cancel", `{}`, "cancel"},
		// A missing "same" must not count as "yes, the same code".
		{"pairing/confirm", `{"code":"C"}`, ""},
		// Anything unclear changes nothing. A missing "approve" is not a yes.
		{"approvals/decide", `{"id":"a"}`, ""},
		{"approvals/decide", `{"id":"a","approve":true,"always":true,"for_seconds":5}`, ""},
		{"approvals/decide", `{"id":"a","approve":true,"for_seconds":-5}`, ""},
		{"approvals/decide", `{"id":"a","approve":true,"for_seconds":9223372036854775807}`, ""},
		{"grants", `{"tool":"t","workspace":"app"}`, ""},
		{"grants", `{"tool":"t","always":true,"oops":1}`, ""},
		{"tools", `{"name":"nope","on":true}`, ""},
	} {
		srv, fb := newTestServer(t, "")
		code, body := post(t, srv, "/api/"+tc.path, "", json.RawMessage(tc.body))
		if got := strings.Join(fb.changes, "; "); got != tc.want {
			t.Errorf("%s %s: did %q, want %q", tc.path, tc.body, got, tc.want)
		}
		if ok := code == http.StatusOK; ok != (tc.want != "") {
			t.Errorf("%s %s: %d %v", tc.path, tc.body, code, body)
		}
		if code, _ := get(t, srv, "/api/"+tc.path, ""); code == http.StatusOK && !readable[tc.path] {
			t.Errorf("GET %s changed something or pretended to", tc.path)
		}
	}
}

// Any page open in the owner's browser can reach 127.0.0.1. None may approve.
func TestOtherWebsitesCannotUseTheControlSurface(t *testing.T) {
	srv, fb := newTestServer(t, "")
	host := strings.TrimPrefix(srv.URL, "http://")
	for _, tc := range []struct {
		name, host, origin, site string
		ok                       bool
	}{
		{"command line", host, "", "", true},
		{"own page", host, srv.URL, "same-origin", true},
		{"other site", host, "https://evil.example", "cross-site", false},
		{"other site, no origin", host, "", "cross-site", false},
		{"sandboxed frame", host, "null", "cross-site", false},
		{"other local port", host, "http://127.0.0.1:1", "same-site", false},
		{"dns rebinding", "evil.example", "http://evil.example", "same-origin", false},
		{"lookalike host", "127.evil.example", "", "", false},
	} {
		fb.changes = nil
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/approvals/decide", strings.NewReader(`{"id":"a","approve":true}`))
		req.Host = tc.host
		for k, v := range map[string]string{"Origin": tc.origin, "Sec-Fetch-Site": tc.site} {
			if v != "" {
				req.Header.Set(k, v)
			}
		}
		res, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if approved := len(fb.changes) > 0; approved != tc.ok {
			t.Errorf("%s: approved = %v, want %v", tc.name, approved, tc.ok)
		}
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
	for _, path := range []string{"/api/tools", "/api/grants", "/api/jobs", "/api/services", "/api/approvals", "/api/health"} {
		if code, body := get(t, srv, path, ""); code != http.StatusOK {
			t.Fatalf("%s → %d %v", path, code, body)
		}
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
