package allowlist

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sarathyos/sc/internal/registry"
)

// fixture builds a registry + engine over a temp workspace so scope tests use
// real paths (the engine resolves symlinks, which needs real ones).
type fixture struct {
	reg     *registry.Registry
	pol     *Engine
	ws      string
	outside string
	now     time.Time
}

func newFixture(t *testing.T, withDeny bool) *fixture {
	t.Helper()
	root := t.TempDir()
	ws := filepath.Join(root, "ws")
	outside := filepath.Join(root, "private")
	for _, dir := range []string{ws, outside} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	reg := registry.New()
	if err := reg.Register(registry.Capability{
		Name: "files.read", Version: "1.0.0", Kind: registry.KindTool,
		Risk: registry.RiskAuto, Schema: map[string]any{}, Scopes: []string{ws}, NeedsWorkspace: true,
		State: registry.StateEnabled,
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(registry.Capability{
		Name: "files.write", Version: "1.0.0", Kind: registry.KindTool,
		Risk: registry.RiskAsk, Schema: map[string]any{}, Scopes: []string{ws}, NeedsWorkspace: true,
		State: registry.StateEnabled,
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(registry.Capability{
		Name: "sys.info", Version: "1.0.0", Kind: registry.KindTool,
		Risk: registry.RiskAuto, Schema: map[string]any{}, Scopes: []string{},
		State: registry.StateEnabled,
	}); err != nil {
		t.Fatal(err)
	}
	if withDeny {
		if err := reg.Register(registry.Capability{
			Name: "shell.exec", Version: "1.0.0", Kind: registry.KindTool,
			Risk: registry.RiskDeny, Schema: map[string]any{}, State: registry.StateEnabled,
		}); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	pol := New(reg, Options{
		Node:      "node-a",
		SessionID: "boot-1",
		StatePath: filepath.Join(root, "state.json"),
		Now:       func() time.Time { return now },
	})
	return &fixture{reg: reg, pol: pol, ws: ws, outside: outside, now: now}
}

func (f *fixture) allowRead() {
	if err := f.pol.SetAllowlist(Entry{Capability: "files.read", Scopes: []string{f.ws}, Enabled: true}); err != nil {
		panic(err)
	}
}

func path(p string) string { return filepath.Join(p, "file.txt") }

// ------------------------------------------------------------------ risk auto

func TestAutoCapabilityNeedsAnAllowlistRow(t *testing.T) {
	f := newFixture(t, true)
	d := f.pol.Evaluate(Request{Capability: "files.read", Scope: path(f.ws)})
	if d.Code != CodeDisabled {
		t.Fatalf("code = %q (%s), want %s: asking would let a caller nag a tool open", d.Code, d.Reason, CodeDisabled)
	}
}

func TestAutoCapabilityAllowedInScope(t *testing.T) {
	f := newFixture(t, true)
	f.allowRead()
	d := f.pol.Evaluate(Request{Capability: "files.read", Scope: path(f.ws)})
	if !d.Allowed() {
		t.Fatalf("in-scope auto call must be allowed: %s (%s)", d.Code, d.Reason)
	}
}

func TestAutoCapabilityDeniedOutsideScope(t *testing.T) {
	f := newFixture(t, true)
	f.allowRead()
	d := f.pol.Evaluate(Request{Capability: "files.read", Scope: path(f.outside)})
	if d.Code != CodeScopeViolation {
		t.Fatalf("code = %q (%s), want %s", d.Code, d.Reason, CodeScopeViolation)
	}
}

func TestScopeCannotBeEscapedByDotDot(t *testing.T) {
	f := newFixture(t, true)
	f.allowRead()
	escape := filepath.Join(f.ws, "..", "private", "file.txt")
	d := f.pol.Evaluate(Request{Capability: "files.read", Scope: escape})
	if d.Code != CodeScopeViolation {
		t.Fatalf("code = %q (%s), want %s — ../ must not escape a scope",
			d.Code, d.Reason, CodeScopeViolation)
	}
}

func TestScopeCannotBeEscapedBySymlink(t *testing.T) {
	f := newFixture(t, true)
	f.allowRead()
	link := filepath.Join(f.ws, "escape")
	if err := os.Symlink(f.outside, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	d := f.pol.Evaluate(Request{Capability: "files.read", Scope: path(link)})
	if d.Code != CodeScopeViolation {
		t.Fatalf("code = %q (%s), want %s — a symlink out of scope must be refused",
			d.Code, d.Reason, CodeScopeViolation)
	}
}

func TestScopingAutoCapabilityWithNoScopeIsDenied(t *testing.T) {
	f := newFixture(t, true)
	f.allowRead()
	d := f.pol.Evaluate(Request{Capability: "files.read"})
	if d.Code != CodeScopeViolation {
		t.Fatalf("code = %q (%s), want %s — a scoped capability needs its resource",
			d.Code, d.Reason, CodeScopeViolation)
	}
}

func TestUnscopedAutoCapabilityIsAllowedWithoutAScope(t *testing.T) {
	f := newFixture(t, true)
	if err := f.pol.SetAllowlist(Entry{Capability: "sys.info", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	d := f.pol.Evaluate(Request{Capability: "sys.info"})
	if !d.Allowed() {
		t.Fatalf("unscoped auto capability must be allowed: %s (%s)", d.Code, d.Reason)
	}
}

// ------------------------------------------------------------------- risk deny

func TestDenyIsHardCodedAndNoGrantCanOverrideIt(t *testing.T) {
	f := newFixture(t, true)
	// Not allowlistable.
	if err := f.pol.SetAllowlist(Entry{Capability: "shell.exec", Enabled: true}); err == nil {
		t.Fatal("a risk=deny capability must not be allowlistable")
	}
	// Not grantable.
	if _, err := f.pol.AddGrant(Grant{Capability: "shell.exec", Mode: ModePerpetual}); err == nil {
		t.Fatal("a risk=deny capability must not be grantable")
	}
	d := f.pol.Evaluate(Request{Capability: "shell.exec"})
	if d.Code != CodeDenied {
		t.Fatalf("code = %q (%s), want %s", d.Code, d.Reason, CodeDenied)
	}
}

func TestUnknownCapabilityIsNotFound(t *testing.T) {
	f := newFixture(t, true)
	d := f.pol.Evaluate(Request{Capability: "files.telepathy"})
	if d.Code != CodeNotFound {
		t.Fatalf("code = %q, want %s", d.Code, CodeNotFound)
	}
}

func TestDisabledCapabilityIsReported(t *testing.T) {
	f := newFixture(t, true)
	if err := f.reg.SetState("files.read", registry.StateDisabled); err != nil {
		t.Fatal(err)
	}
	f.allowRead()
	d := f.pol.Evaluate(Request{Capability: "files.read", Scope: path(f.ws)})
	if d.Code != CodeDisabled {
		t.Fatalf("code = %q (%s), want %s", d.Code, d.Reason, CodeDisabled)
	}
}

// ------------------------------------------------------------------- risk ask

func TestAskCapabilityNeedsApprovalWithoutAGrant(t *testing.T) {
	f := newFixture(t, true)
	if err := f.pol.SetAllowlist(Entry{Capability: "files.write", Scopes: []string{f.ws}, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	d := f.pol.Evaluate(Request{Capability: "files.write", Scope: path(f.ws)})
	if d.Code != CodeNeedsApproval {
		t.Fatalf("code = %q (%s), want %s", d.Code, d.Reason, CodeNeedsApproval)
	}
}

func TestGrantModesAllowAskCapability(t *testing.T) {
	for _, mode := range []string{ModeOne, ModeSession, ModeTask, ModeTime, ModePerpetual} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t, false)
			_ = f.pol.SetAllowlist(Entry{Capability: "files.write", Scopes: []string{f.ws}, Enabled: true})
			g := Grant{Capability: "files.write", Mode: mode, Source: SourceCLI}
			switch mode {
			case ModeTime:
				ttl := 300
				g.TTL = &ttl
			case ModeTask:
				g.JobID = "job-1"
			}
			scope := path(f.ws)
			g.Scope = &scope
			if _, err := f.pol.AddGrant(g); err != nil {
				t.Fatalf("AddGrant(%s): %v", mode, err)
			}
			d := f.pol.Evaluate(Request{
				Capability: "files.write", Scope: path(f.ws),
				JobID: "job-1", CallID: "call-1",
			})
			if !d.Allowed() {
				t.Fatalf("mode=%s must allow the call: %s (%s)", mode, d.Code, d.Reason)
			}
			if d.Grant == nil || d.Grant.Mode != mode {
				t.Fatalf("decision must report the grant used, got %+v", d.Grant)
			}
		})
	}
}

func TestOneShotGrantIsConsumedByTheFirstCall(t *testing.T) {
	f := newFixture(t, false)
	_ = f.pol.SetAllowlist(Entry{Capability: "files.write", Scopes: []string{f.ws}, Enabled: true})
	scope := path(f.ws)
	created, err := f.pol.AddGrant(Grant{
		Capability: "files.write", Mode: ModeOne, Scope: &scope, Source: SourceCLI,
	})
	if err != nil {
		t.Fatal(err)
	}
	req := Request{Capability: "files.write", Scope: path(f.ws), CallID: "call-1"}
	if d := f.pol.Evaluate(req); !d.Allowed() {
		t.Fatalf("first call must be allowed: %s", d.Reason)
	}
	d := f.pol.Evaluate(req)
	if d.Code != CodeNeedsApproval {
		t.Fatalf("second call code = %q (%s), want %s — a one-shot grant is spent",
			d.Code, d.Reason, CodeNeedsApproval)
	}
	// And the stored grant reflects the spend, so the UI shows it as inactive.
	for _, g := range f.pol.Grants() {
		if g.ID == created.ID && g.Active(f.now) {
			t.Fatal("the consumed grant must not report active")
		}
	}
}

func TestRevokedGrantStopsWorking(t *testing.T) {
	f := newFixture(t, false)
	_ = f.pol.SetAllowlist(Entry{Capability: "files.write", Scopes: []string{f.ws}, Enabled: true})
	scope := path(f.ws)
	g, err := f.pol.AddGrant(Grant{Capability: "files.write", Mode: ModePerpetual, Scope: &scope, Source: SourceUI})
	if err != nil {
		t.Fatal(err)
	}
	if d := f.pol.Evaluate(Request{Capability: "files.write", Scope: path(f.ws)}); !d.Allowed() {
		t.Fatalf("granted call must be allowed: %s", d.Reason)
	}
	if _, err := f.pol.RevokeGrant(g.ID); err != nil {
		t.Fatal(err)
	}
	if d := f.pol.Evaluate(Request{Capability: "files.write", Scope: path(f.ws)}); d.Code != CodeNeedsApproval {
		t.Fatalf("after revocation code = %q (%s), want %s", d.Code, d.Reason, CodeNeedsApproval)
	}
}

func TestExpiredTimeGrantStopsWorking(t *testing.T) {
	f := newFixture(t, false)
	_ = f.pol.SetAllowlist(Entry{Capability: "files.write", Scopes: []string{f.ws}, Enabled: true})
	scope := path(f.ws)
	ttl := 60
	g, err := f.pol.AddGrant(Grant{
		Capability: "files.write", Mode: ModeTime, Scope: &scope, TTL: &ttl, Source: SourceCLI,
	})
	if err != nil {
		t.Fatal(err)
	}
	if d := f.pol.Evaluate(Request{Capability: "files.write", Scope: path(f.ws)}); !d.Allowed() {
		t.Fatalf("within TTL the call must be allowed: %s", d.Reason)
	}
	// Move the clock past the TTL.
	f.pol.opts.Now = func() time.Time { return f.now.Add(2 * time.Minute) }
	if d := f.pol.Evaluate(Request{Capability: "files.write", Scope: path(f.ws)}); d.Code != CodeNeedsApproval {
		t.Fatalf("after expiry code = %q (%s), want %s", d.Code, d.Reason, CodeNeedsApproval)
	}
	for _, stored := range f.pol.Grants() {
		if stored.ID == g.ID && !stored.Expired(f.pol.opts.Now()) {
			t.Fatal("the grant should report expired")
		}
	}
}

func TestTimeGrantRequiresTTL(t *testing.T) {
	f := newFixture(t, false)
	if _, err := f.pol.AddGrant(Grant{Capability: "files.write", Mode: ModeTime}); err == nil {
		t.Fatal("mode=time without ttl must be rejected")
	}
}

func TestNonTimeGrantRejectsTTL(t *testing.T) {
	f := newFixture(t, false)
	ttl := 30
	if _, err := f.pol.AddGrant(Grant{
		Capability: "files.write", Mode: ModePerpetual, TTL: &ttl,
	}); err == nil {
		t.Fatal("a perpetual grant with a ttl is a contradiction and must be rejected")
	}
}

func TestTaskGrantOnlyAppliesToItsJob(t *testing.T) {
	f := newFixture(t, false)
	_ = f.pol.SetAllowlist(Entry{Capability: "files.write", Scopes: []string{f.ws}, Enabled: true})
	scope := path(f.ws)
	if _, err := f.pol.AddGrant(Grant{
		Capability: "files.write", Mode: ModeTask, Scope: &scope,
		JobID: "job-1", Source: SourceUI,
	}); err != nil {
		t.Fatal(err)
	}
	if d := f.pol.Evaluate(Request{
		Capability: "files.write", Scope: path(f.ws), JobID: "job-1",
	}); !d.Allowed() {
		t.Fatalf("the bound job must be allowed: %s", d.Reason)
	}
	for _, job := range []string{"job-2", ""} {
		d := f.pol.Evaluate(Request{Capability: "files.write", Scope: path(f.ws), JobID: job})
		if d.Code != CodeNeedsApproval {
			t.Fatalf("job %q code = %q, want %s — a task grant must not leak",
				job, d.Code, CodeNeedsApproval)
		}
	}
}

func TestGrantScopeOutsideTheCeilingIsRejected(t *testing.T) {
	f := newFixture(t, false)
	outside := path(f.outside)
	_, err := f.pol.AddGrant(Grant{
		Capability: "files.write", Mode: ModePerpetual, Scope: &outside, Source: SourceUI,
	})
	if err == nil {
		t.Fatal("a grant scoped outside the capability's declared scopes must be rejected")
	}
}

func TestGrantScopeNarrowsTheAllowlist(t *testing.T) {
	f := newFixture(t, false)
	_ = f.pol.SetAllowlist(Entry{Capability: "files.write", Scopes: []string{f.ws}, Enabled: true})
	narrow := filepath.Join(f.ws, "notes")
	if err := os.MkdirAll(narrow, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pol.AddGrant(Grant{
		Capability: "files.write", Mode: ModePerpetual, Scope: &narrow, Source: SourceUI,
	}); err != nil {
		t.Fatal(err)
	}
	if d := f.pol.Evaluate(Request{
		Capability: "files.write", Scope: path(narrow),
	}); !d.Allowed() {
		t.Fatalf("in-grant-scope must be allowed: %s", d.Reason)
	}
	// Outside the grant but inside the allowlist: no other grant covers it.
	if d := f.pol.Evaluate(Request{
		Capability: "files.write", Scope: path(f.ws),
	}); d.Code != CodeNeedsApproval {
		t.Fatalf("code = %q (%s), want %s — a grant narrows, it does not generalise",
			d.Code, d.Reason, CodeNeedsApproval)
	}
}

// ---------------------------------------------------------------- allowlisting

func TestAllowlistRowCannotWidenTheCapabilityCeiling(t *testing.T) {
	f := newFixture(t, false)
	err := f.pol.SetAllowlist(Entry{
		Capability: "files.read", Scopes: []string{f.outside}, Enabled: true,
	})
	if err == nil {
		t.Fatal("an allowlist row outside the capability's declared scopes must be rejected")
	}
}

func TestAllowlistRowCanNarrowTheCeiling(t *testing.T) {
	f := newFixture(t, false)
	sub := filepath.Join(f.ws, "notes")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := f.pol.SetAllowlist(Entry{
		Capability: "files.read", Scopes: []string{sub}, Enabled: true,
	}); err != nil {
		t.Fatalf("narrowing must be allowed: %v", err)
	}
	if d := f.pol.Evaluate(Request{Capability: "files.read", Scope: path(sub)}); !d.Allowed() {
		t.Fatalf("narrowed scope must be allowed: %s", d.Reason)
	}
	if d := f.pol.Evaluate(Request{Capability: "files.read", Scope: path(f.ws)}); d.Code != CodeScopeViolation {
		t.Fatalf("code = %q, want %s outside the narrowed scope", d.Code, CodeScopeViolation)
	}
}

func TestDisabledAllowlistRowBlocksAutoCapability(t *testing.T) {
	f := newFixture(t, false)
	if err := f.pol.SetAllowlist(Entry{Capability: "files.read", Scopes: []string{f.ws}, Enabled: false}); err != nil {
		t.Fatal(err)
	}
	d := f.pol.Evaluate(Request{Capability: "files.read", Scope: path(f.ws)})
	if d.Code != CodeDisabled {
		t.Fatalf("code = %q (%s), want %s for a disabled row", d.Code, d.Reason, CodeDisabled)
	}
}

// ------------------------------------------------------------------ persisted

func TestStatePersistsAndSessionGrantsDoNotSurviveRestart(t *testing.T) {
	root := t.TempDir()
	ws := filepath.Join(root, "ws")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	newEngine := func(session string) *Engine {
		reg := registry.New()
		if err := reg.Register(registry.Capability{
			Name: "files.write", Version: "1.0.0", Kind: registry.KindTool,
			Risk: registry.RiskAsk, Schema: map[string]any{}, Scopes: []string{ws}, NeedsWorkspace: true,
			State: registry.StateEnabled,
		}); err != nil {
			t.Fatal(err)
		}
		return New(reg, Options{
			Node: "node-a", SessionID: session,
			StatePath: filepath.Join(root, "state.json"),
		})
	}

	first := newEngine("boot-1")
	if err := first.SetAllowlist(Entry{Capability: "files.write", Scopes: []string{ws}, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	scope := filepath.Join(ws, "a.txt")
	if _, err := first.AddGrant(Grant{
		Capability: "files.write", Mode: ModeSession, Scope: &scope, Source: SourceCLI,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := first.AddGrant(Grant{
		Capability: "files.write", Mode: ModePerpetual, Scope: &scope, Source: SourceCLI,
	}); err != nil {
		t.Fatal(err)
	}

	// Same session: both grants still work.
	sameSession := newEngine("boot-1")
	if len(sameSession.Grants()) != 2 {
		t.Fatalf("reloaded %d grants, want 2", len(sameSession.Grants()))
	}
	// New session: the session grant is dropped, the perpetual one survives.
	restarted := newEngine("boot-2")
	active := 0
	for _, g := range restarted.ActiveGrants() {
		if g.Mode == ModePerpetual {
			active++
		}
		if g.Mode == ModeSession {
			t.Fatal("a session grant must not survive a daemon restart")
		}
	}
	if active != 1 {
		t.Fatalf("active grants = %d, want 1 (the perpetual one)", active)
	}
	if len(restarted.Allowlist()) != 1 {
		t.Fatal("the allowlist must survive a restart")
	}
}

func TestLoadRejectsARegistryVersionMismatch(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "state.json")
	body := `{"registry_version": 99, "node":"node-a", "session_id":"x", "allowlist":[], "grants":[]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	reg := registry.New()
	pol := New(reg, Options{Node: "node-a", StatePath: path})
	if pol.LoadError() == nil {
		t.Fatal("a state file from another registry version must be a startup error")
	}
}

func TestLoadNarrowsStaleScopes(t *testing.T) {
	root := t.TempDir()
	ws := filepath.Join(root, "ws")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "state.json")
	// A hand-edited state file claiming a scope the build does not declare, plus
	// a capability that no longer exists.
	body := `{"registry_version":2,"node":"node-a","session_id":"boot-1","saved_at":"2026-10-02T00:00:00Z",
	  "allowlist":[
	    {"capability":"files.read","scopes":["/etc"],"enabled":true,"source":"policy"},
	    {"capability":"files.gone","scopes":[],"enabled":true,"source":"policy"}
	  ],
	  "grants":[]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	reg := registry.New()
	if err := reg.Register(registry.Capability{
		Name: "files.read", Version: "1.0.0", Kind: registry.KindTool,
		Risk: registry.RiskAuto, Schema: map[string]any{}, Scopes: []string{ws}, NeedsWorkspace: true,
		State: registry.StateEnabled,
	}); err != nil {
		t.Fatal(err)
	}
	pol := New(reg, Options{Node: "node-a", SessionID: "boot-1", StatePath: path})
	if err := pol.LoadError(); err != nil {
		t.Fatalf("load: %v", err)
	}
	rows := pol.Allowlist()
	if len(rows) != 1 {
		t.Fatalf("loaded %d rows, want 1 — an unknown capability must be dropped", len(rows))
	}
	if len(rows[0].Scopes) != 0 {
		t.Fatalf("stale scope survived: %v", rows[0].Scopes)
	}
	// Losing every workspace must turn the tool off. An empty list means "all of
	// them", so keeping the row on would have widened it.
	for _, scope := range []string{"/etc/passwd", filepath.Join(ws, "a.txt")} {
		if d := pol.Evaluate(Request{Capability: "files.read", Scope: scope}); d.Code != CodeDisabled {
			t.Fatalf("%s: code = %q, want %s", scope, d.Code, CodeDisabled)
		}
	}
}

// ------------------------------------------------- regressions from §F review
//
// These two cases were found by looking at a screenshot of the shell's Logs
// screen, not by a failing assertion: an unscoped capability was being denied
// with "requires a scoped resource", and a spent one-shot grant was displayed as
// "active". Both are recorded here so the screenshots cannot regress them.

func TestUnscopedCapabilityIsNotScopeGated(t *testing.T) {
	f := newFixture(t, false)
	// sys.info declares no scopes: there is no resource to be inside of.
	if err := f.pol.SetAllowlist(Entry{Capability: "sys.info", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	d := f.pol.Evaluate(Request{Capability: "sys.info"})
	if !d.Allowed() {
		t.Fatalf("an unscoped auto capability must be allowed: %s (%s)", d.Code, d.Reason)
	}
}

func TestScopedAllowlistRowForAnUnscopedCapabilityIsRejected(t *testing.T) {
	f := newFixture(t, false)
	err := f.pol.SetAllowlist(Entry{
		Capability: "sys.info", Scopes: []string{f.ws}, Enabled: true,
	})
	if err == nil {
		t.Fatal("a scoped row on a capability with no scopes must be rejected: " +
			"it would demand a scope for a call that has no resource")
	}
	if !strings.Contains(err.Error(), "no scopes") {
		t.Fatalf("error should explain why: %v", err)
	}
}

func TestGrantViewReportsSpentOneShots(t *testing.T) {
	f := newFixture(t, false)
	_ = f.pol.SetAllowlist(Entry{Capability: "files.write", Scopes: []string{f.ws}, Enabled: true})
	scope := path(f.ws)
	created, err := f.pol.AddGrant(Grant{
		Capability: "files.write", Mode: ModeOne, Scope: &scope, Source: SourceCLI,
	})
	if err != nil {
		t.Fatal(err)
	}
	views := f.pol.GrantViews()
	if len(views) != 1 || views[0]["state"] != "active" {
		t.Fatalf("a fresh grant must read active, got %v", views)
	}
	req := Request{Capability: "files.write", Scope: path(f.ws), CallID: "c1"}
	if d := f.pol.Evaluate(req); !d.Allowed() {
		t.Fatalf("precondition: %s", d.Reason)
	}
	// After the call the grant is spent, and the UI must not keep calling it active.
	for _, view := range f.pol.GrantViews() {
		if view["id"] == created.ID && view["state"] != "spent" {
			t.Fatalf("a consumed one-shot grant must read spent, got %v", view["state"])
		}
	}
}

func TestGrantViewReportsRevokedAndExpired(t *testing.T) {
	f := newFixture(t, false)
	_ = f.pol.SetAllowlist(Entry{Capability: "files.write", Scopes: []string{f.ws}, Enabled: true})
	scope := path(f.ws)
	revoked, err := f.pol.AddGrant(Grant{
		Capability: "files.write", Mode: ModePerpetual, Scope: &scope, Source: SourceUI,
	})
	if err != nil {
		t.Fatal(err)
	}
	ttl := 30
	expiring, err := f.pol.AddGrant(Grant{
		Capability: "files.write", Mode: ModeTime, Scope: &scope, TTL: &ttl, Source: SourceUI,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pol.RevokeGrant(revoked.ID); err != nil {
		t.Fatal(err)
	}
	f.pol.opts.Now = func() time.Time { return f.now.Add(time.Hour) }

	states := map[string]string{}
	for _, view := range f.pol.GrantViews() {
		states[view["id"].(string)] = view["state"].(string)
	}
	if states[revoked.ID] != "revoked" {
		t.Errorf("revoked grant state = %q", states[revoked.ID])
	}
	if states[expiring.ID] != "expired" {
		t.Errorf("expired grant state = %q", states[expiring.ID])
	}
}

func TestPolicySummarySaysWhereItCameFrom(t *testing.T) {
	f := newFixture(t, false)
	if src := f.pol.Summary()["source"]; src != "new: nothing is turned on yet" {
		t.Fatalf("first-boot source = %v", src)
	}
	// Persist, then reload in a new engine: the summary must name the file.
	if err := f.pol.SetAllowlist(Entry{Capability: "sys.info", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	reg2 := registry.New()
	if err := reg2.Register(registry.Capability{
		Name: "sys.info", Version: "1.0.0", Kind: registry.KindTool,
		Risk: registry.RiskAuto, Schema: map[string]any{}, State: registry.StateEnabled,
	}); err != nil {
		t.Fatal(err)
	}
	reloaded := New(reg2, Options{
		Node: "node-a", SessionID: "boot-2", StatePath: f.pol.opts.StatePath,
	})
	if err := reloaded.LoadError(); err != nil {
		t.Fatal(err)
	}
	if src := reloaded.Summary()["source"]; !strings.Contains(src.(string), "loaded from") {
		t.Fatalf("reloaded source = %v", src)
	}
}

// An approval stands in for a grant and nothing else.
func TestApprovalSatisfiesOnlyConsent(t *testing.T) {
	f := newFixture(t, true)
	in := Request{Capability: "files.write", Scope: path(f.ws), Approval: "appr-1"}
	if d := f.pol.Evaluate(in); d.Code != CodeDisabled {
		t.Errorf("turned off: code = %q, want %s", d.Code, CodeDisabled)
	}
	_ = f.pol.SetAllowlist(Entry{Capability: "files.write", Scopes: []string{f.ws}, Enabled: true})
	if d := f.pol.Evaluate(in); !d.Allowed() {
		t.Errorf("approved call refused: %s", d.Reason)
	}
	out := in
	out.Scope = path(f.outside)
	if d := f.pol.Evaluate(out); d.Code != CodeScopeViolation {
		t.Errorf("outside: code = %q, want %s", d.Code, CodeScopeViolation)
	}
	if d := f.pol.Evaluate(Request{Capability: "shell.exec", Approval: "appr-1"}); d.Code != CodeDenied {
		t.Errorf("deny: code = %q, want %s", d.Code, CodeDenied)
	}
	in.Approval = ""
	if d := f.pol.Evaluate(in); d.Code != CodeNeedsApproval {
		t.Errorf("an approval outlived its call: code = %q", d.Code)
	}
}

// On a node with no workspaces, the file tools once had no limit at all.
func TestNoWorkspacesMeansNoFileAccess(t *testing.T) {
	reg := registry.New()
	if err := reg.Register(registry.Capability{
		Name: "files.read", Version: "1.0.0", Kind: registry.KindTool, NeedsWorkspace: true,
		Risk: registry.RiskAuto, Schema: map[string]any{}, State: registry.StateEnabled,
	}); err != nil {
		t.Fatal(err)
	}
	pol := New(reg, Options{Node: "node-a"})
	if err := pol.SetAllowlist(Entry{Capability: "files.read", Enabled: true}); err == nil {
		t.Error("a file tool was turned on with nowhere to work")
	}
	if d := pol.Evaluate(Request{Capability: "files.read", Scope: "/etc/passwd"}); d.Allowed() {
		t.Error("a node with no workspaces served /etc/passwd")
	}
}

// The owner decides which tools ask, in both directions and per folder. A tool that
// ignored the choice would either run behind their back or nag them.
func TestTheOwnerDecidesWhatAsks(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	inner := filepath.Join(a, "inner")
	if err := os.Mkdir(inner, 0o755); err != nil {
		t.Fatal(err)
	}
	reg := registry.New()
	for name, risk := range map[string]string{"t.auto": RiskAuto, "t.ask": RiskAsk} {
		if err := reg.Register(registry.Capability{
			Name: name, Version: "1.0.0", Kind: registry.KindTool, Risk: risk, Schema: map[string]any{},
			NeedsWorkspace: true, Scopes: []string{a, b, inner},
		}); err != nil {
			t.Fatal(err)
		}
		if err := reg.SetState(name, registry.StateEnabled); err != nil {
			t.Fatal(err)
		}
	}
	state := filepath.Join(t.TempDir(), "state.json")
	e := New(reg, Options{Node: "n", StatePath: state})
	set := func(tool string, scopes []string, consent map[string]string) {
		t.Helper()
		if err := e.SetAllowlist(Entry{Capability: tool, Scopes: scopes, Enabled: true, Consent: consent}); err != nil {
			t.Fatal(err)
		}
	}
	want := func(when, tool, scope, code string) {
		t.Helper()
		if d := e.Evaluate(Request{Capability: tool, Scope: scope}); d.Code != code {
			t.Errorf("%s: %s = %s (%s), want %s", when, tool, d.Code, d.Reason, code)
		}
	}
	set("t.auto", []string{a, b}, map[string]string{a: ConsentAsk})
	set("t.ask", []string{a, b}, map[string]string{a: ConsentFree})
	check := func(when string) {
		want(when, "t.auto", a, CodeNeedsApproval)
		want(when, "t.auto", b, CodeAllow)
		want(when, "t.ask", a, CodeAllow)
		want(when, "t.ask", b, CodeNeedsApproval)
	}
	check("as chosen")
	e = New(reg, Options{Node: "n", StatePath: state})
	check("after a restart")

	set("t.ask", []string{a, b, inner}, map[string]string{inner: ConsentAsk})
	want("added a folder", "t.ask", a, CodeAllow)
	want("stricter folder inside a free one", "t.ask", inner, CodeNeedsApproval)

	// A folder taken away and given back starts from the tool's own default.
	if err := e.DropScope(a); err != nil {
		t.Fatal(err)
	}
	set("t.ask", []string{a, b}, nil)
	want("shared again", "t.ask", a, CodeNeedsApproval)

	// Choosing "ask" has to end permissions given earlier, or nothing would change.
	if _, err := e.AddGrant(Grant{Capability: "t.ask", Scope: &b, Mode: ModePerpetual}); err != nil {
		t.Fatal(err)
	}
	want("always approved", "t.ask", b, CodeAllow)
	if err := e.RevokeCovering("t.ask", b); err != nil {
		t.Fatal(err)
	}
	want("asks again", "t.ask", b, CodeNeedsApproval)
}
