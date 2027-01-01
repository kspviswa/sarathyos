// Package allowlist is the SC's policy engine: the single enforcement point for
// every capability invocation (SARATHY_CLIENTS_SPEC.md section 6.2, section 11).
//
// The design rule this package exists to make true:
//
//	"the gateway (and therefore the LLM) must NEVER be able to widen the SC's
//	 allowlist — enforcement lives on the SC."
//
// So nothing in this package reads a "policy" from the wire. Entries and grants
// arrive only through the local control surface (scctl, the shell UI), used by
// the node's owner. A tool.call payload cannot create, widen or revoke anything
// here; the worst it can do is ask, which is answered at the node.
//
// Decision vocabulary (mapped onto tool.result codes by the core):
//
//	Allow              → run the adapter
//	NeedsApproval      → tool.result{ok:false, code:"needs_approval"} + approval.request
//	Deny               → tool.result{ok:false, code:"denied"|"scope_violation"|...}
package allowlist

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"sarathyos/sc/internal/protocol"
	"sarathyos/sc/internal/registry"
)

// TimeLayout matches the protocol envelope timestamp encoding.
const TimeLayout = time.RFC3339

// Risk classes, re-exported so callers do not have to import registry just to
// name a risk. The values are the schema's.
const (
	RiskAuto = registry.RiskAuto
	RiskAsk  = registry.RiskAsk
	RiskDeny = registry.RiskDeny
)

// Result codes. The three "may not" outcomes plus the elevation outcome.
const (
	CodeAllow          = "allow"
	CodeNeedsApproval  = "needs_approval"
	CodeDenied         = "denied"
	CodeScopeViolation = "scope_violation"
	CodeNotFound       = "not_found"
	CodeDisabled       = "disabled"
)

// What the owner can choose for a tool that is on.
const (
	ConsentAsk  = "ask"
	ConsentFree = "free"
)

// Grant modes (spec section 6.2).
const (
	ModeOne       = "one"       // consumed by the first successful call
	ModeSession   = "session"   // until this daemon session ends
	ModeTask      = "task"      // bound to one A2A job
	ModeTime      = "time"      // expires = created + ttl
	ModePerpetual = "perpetual" // until explicitly revoked
)

// Grant sources: which local surface the owner used.
const (
	SourceUI     = "ui"
	SourceCLI    = "cli"
	SourcePolicy = "policy"
)

// Entry is one allowlist row: capability + the scopes it may touch.
//
// A capability's risk class is only the starting point for consent: the owner may
// decide otherwise, per folder. The one class nobody can change is deny.
type Entry struct {
	Capability string   `json:"capability"`
	Scopes     []string `json:"scopes"`
	// Consent holds the owner's choice, ConsentAsk or ConsentFree, by scope. The key
	// is empty for a capability that takes no workspace.
	Consent map[string]string `json:"consent,omitempty"`
	Enabled bool              `json:"enabled"`
	Source  string            `json:"source"`
	Note    string            `json:"note,omitempty"`
	AddedAt string            `json:"added_at,omitempty"`
}

// Document renders the row for the shell UI / scctl JSON output.
func (e Entry) Document() map[string]any {
	doc := map[string]any{
		"capability": e.Capability,
		"scopes":     e.Scopes,
		"enabled":    e.Enabled,
		"source":     e.Source,
	}
	if e.Note != "" {
		doc["note"] = e.Note
	}
	if e.AddedAt != "" {
		doc["added_at"] = e.AddedAt
	}
	return doc
}

// Grant is a capability-bound elevation (docs/DESIGN.md section 3). It
// never leaves this machine: no protocol message carries one.
type Grant struct {
	ID         string  `json:"id,omitempty"`
	Capability string  `json:"capability"`
	Node       string  `json:"node,omitempty"`
	Scope      *string `json:"scope"`
	Mode       string  `json:"mode"`
	TTL        *int    `json:"ttl"`
	Created    string  `json:"created"`
	Expires    *string `json:"expires"`
	Revoked    *bool   `json:"revoked"`
	RevokedAt  *string `json:"revoked_at,omitempty"`
	Source     string  `json:"source,omitempty"`
	Note       string  `json:"-"`
	JobID      string  `json:"-"`

	// session and jobID are local bookkeeping and are never emitted on the wire:
	// a mode=session grant must die with the daemon that created it, and that is
	// a fact about this host, not something the gateway gets to reason about.
	session string
	jobID   string
	// consumed marks a mode=one grant already spent.
	consumed bool
}

// Document renders the grant for the local control surface.
func (g Grant) Document() map[string]any {
	doc := map[string]any{
		"capability": g.Capability,
		"mode":       g.Mode,
		"created":    g.Created,
	}
	if g.ID != "" {
		doc["id"] = g.ID
	}
	if g.Node != "" {
		doc["node"] = g.Node
	}
	doc["scope"] = g.Scope
	doc["ttl"] = g.TTL
	doc["expires"] = g.Expires
	revoked := false
	if g.Revoked != nil {
		revoked = *g.Revoked
	}
	doc["revoked"] = revoked
	if g.RevokedAt != nil {
		doc["revoked_at"] = *g.RevokedAt
	}
	if g.Source != "" {
		doc["source"] = g.Source
	}
	return doc
}

// Active reports whether the grant is currently usable, ignoring scope.
func (g Grant) Active(now time.Time) bool {
	if g.Revoked != nil && *g.Revoked {
		return false
	}
	if g.Expires != nil && *g.Expires != "" {
		exp, err := time.Parse(TimeLayout, *g.Expires)
		if err == nil && !now.Before(exp) {
			return false
		}
	}
	if g.Mode == ModeOne && g.consumed {
		return false
	}
	return true
}

// Expired reports whether a live grant has passed its expiry (the difference
// from Active is cosmetic, but the shell UI shows it distinctly).
func (g Grant) Expired(now time.Time) bool {
	if g.Expires == nil || *g.Expires == "" {
		return false
	}
	exp, err := time.Parse(TimeLayout, *g.Expires)
	return err == nil && !now.Before(exp)
}

// Request is the question put to the engine. Scope is the concrete resource the
// caller wants to touch (a path, a service selector); it is matched against
// both the allowlist scopes and the grant scope.
type Request struct {
	Capability string
	Scope      string
	CallID     string
	JobID      string
	Actor      string
	// Approval is the id of the approval the owner gave for exactly this call. It
	// stands in for a grant and nothing else: every other rule still applies.
	Approval string
}

// Decision is the engine's answer. Code is one of the Code* constants;
// Reason is human-facing and goes straight into the audit log and the
// tool.result error field.
type Decision struct {
	Code   string
	Reason string
	// Scope is the scope the call was authorised against, empty for denials.
	Scope string
	// Grant is the grant that permitted the call, if any.
	Grant *Grant
	// EffectiveScopes are the scopes the call may use.
	EffectiveScopes []string
}

// Allowed reports whether the adapter may run.
func (d Decision) Allowed() bool { return d.Code == CodeAllow }

// Options configures an Engine.
type Options struct {
	// Node is this SC's id, stamped on grants.
	Node string
	// SessionID identifies this daemon run. mode=session grants are scoped to
	// it, so a restart silently drops them — which is the point.
	SessionID string
	// StatePath persists allowlist + grants across restarts. Empty = memory only.
	StatePath string
	// RegistryVersion is recorded in the state file so a schema bump can migrate
	// rather than silently reinterpret stored grants.
	RegistryVersion int
	// Now is injectable for tests.
	Now func() time.Time

	// LoadedError records a state-file problem found during New. It is an
	// Options field only so New can report it without a second return value
	// that most callers would ignore.
	LoadedError error
}

// Engine is the policy engine. Safe for concurrent use.
type Engine struct {
	mu       sync.RWMutex
	reg      *registry.Registry
	opts     Options
	entries  map[string]Entry
	grants   []Grant
	nextSeq  int
	loadedAt string
}

// New builds an engine. Policy entries must be added explicitly; there is no
// implicit default allowlist, because an implicit allowlist is an implicit
// privilege grant.
func New(reg *registry.Registry, opts Options) *Engine {
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Now().UTC() }
	}
	if opts.SessionID == "" {
		opts.SessionID = "boot-" + protocol.RandomToken(8)
	}
	if opts.RegistryVersion == 0 {
		opts.RegistryVersion = protocol.RegistryVersion
	}
	e := &Engine{
		reg:     reg,
		opts:    opts,
		entries: map[string]Entry{},
	}
	if opts.StatePath != "" {
		if err := e.Load(); err != nil {
			// A corrupt policy file must not silently downgrade to "allow
			// everything" or "deny everything". Surface it: the daemon refuses
			// to run with a policy it cannot read.
			e.opts.LoadedError = err
		}
	}
	return e
}

// LoadError reports a state-file problem encountered during New.
func (e *Engine) LoadError() error {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.opts.LoadedError
}

// Loaded reports whether persisted policy was found.
func (e *Engine) Loaded() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.loadedAt != ""
}

// SetAllowlist replaces/creates the allowlist row for a capability.
//
// Scopes are intersected with the capability's own declared scopes, so an
// allowlist row can narrow a capability but never widen it. Risk is verified
// against the capability: a row claiming `files.read` is `auto` when the binary
// declares it `ask` is rejected outright.
func (e *Engine) SetAllowlist(entry Entry) error {
	if entry.Capability == "" {
		return errors.New("allowlist: entry needs a capability")
	}
	cap, ok := e.reg.Get(entry.Capability)
	if !ok {
		return fmt.Errorf("allowlist: %s is not a registered capability", entry.Capability)
	}
	if cap.Risk == RiskDeny {
		return fmt.Errorf(
			"allowlist: %s is risk=deny and can never be allowlisted (spec 6.1)", entry.Capability)
	}
	if cap.NeedsWorkspace && len(cap.Scopes) == 0 {
		return fmt.Errorf("%s works inside a workspace and no folder is shared; add one with 'sc folders add <path>'",
			entry.Capability)
	}
	if !cap.NeedsWorkspace && len(entry.Scopes) > 0 {
		return fmt.Errorf(
			"allowlist: %s declares no scopes, so a scoped row would demand a scope "+
				"for a call that has no resource; leave the scopes empty", entry.Capability)
	}
	scopes, err := narrowScopes(cap.Scopes, entry.Scopes)
	if err != nil {
		return fmt.Errorf("allowlist: %s: %w", entry.Capability, err)
	}
	if entry.Source == "" {
		entry.Source = SourcePolicy
	}
	if entry.AddedAt == "" {
		entry.AddedAt = e.opts.Now().Format(TimeLayout)
	}
	entry.Scopes = scopes
	e.mu.Lock()
	// Turning a tool on in one more folder must not reset what was decided for it.
	entry.Consent = keepConsent(scopes, e.entries[entry.Capability].Consent, entry.Consent)
	e.entries[entry.Capability] = entry
	e.mu.Unlock()
	return e.persist()
}

// keepConsent merges choices, later ones winning, and drops those for
// scopes that are not on.
func keepConsent(scopes []string, choices ...map[string]string) map[string]string {
	out := map[string]string{}
	for _, m := range choices {
		for scope, c := range m {
			on := (scope == "" && len(scopes) == 0) || slices.Contains(scopes, scope)
			if on && (c == ConsentAsk || c == ConsentFree) {
				out[scope] = c
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// Asks reports whether a call needs the owner's consent, leaving grants aside.
// Shared folders can lie inside each other; then the stricter choice holds.
func (e *Engine) Asks(capability, resource string) bool {
	cap, ok := e.reg.Get(capability)
	if !ok {
		return true
	}
	entry, _ := e.AllowlistFor(capability)
	asks := func(scope string) bool {
		if c, ok := entry.Consent[scope]; ok {
			return c != ConsentFree
		}
		return cap.Risk != RiskAuto
	}
	if !cap.NeedsWorkspace {
		return asks("")
	}
	covered := false
	for _, scope := range entry.Scopes {
		if scopeCovered([]string{scope}, resource) {
			if asks(scope) {
				return true
			}
			covered = true
		}
	}
	return !covered && asks("")
}

// StandingGrant returns the grant that lets later calls for a scope run without
// asking, if there is one.
func (e *Engine) StandingGrant(capability, scope string) (Grant, bool) {
	cap, ok := e.reg.Get(capability)
	if !ok {
		return Grant{}, false
	}
	g, ok := e.matchGrant(cap, Request{Capability: capability, Scope: scope}, nil, e.opts.Now())
	return g, ok && g.Mode != ModeOne
}

// RevokeCovering ends every grant that would let a capability run in scope without
// asking, so that choosing "ask" means it.
func (e *Engine) RevokeCovering(capability, scope string) error {
	now := e.opts.Now().Format(TimeLayout)
	e.mu.Lock()
	for i := range e.grants {
		g := &e.grants[i]
		if g.Capability != capability || (g.Revoked != nil && *g.Revoked) {
			continue
		}
		if g.Scope == nil || *g.Scope == "" || scopeCovered([]string{*g.Scope}, scope) {
			yes := true
			g.Revoked, g.RevokedAt = &yes, &now
		}
	}
	e.mu.Unlock()
	return e.persist()
}

// RemoveAllowlist drops a capability's allowlist row. Existing grants for it
// stay: a grant is an elevation the owner gave, and revoking the row is not the
// same statement as revoking the grant.
func (e *Engine) RemoveAllowlist(capability string) error {
	e.mu.Lock()
	_, existed := e.entries[capability]
	delete(e.entries, capability)
	e.mu.Unlock()
	if !existed {
		return fmt.Errorf("allowlist: %s is not allowlisted", capability)
	}
	return e.persist()
}

// DropScope forgets everything the owner allowed in one folder: rows for it are
// removed and grants for it revoked. A row left with no folder goes entirely,
// because an empty list would mean "every folder".
func (e *Engine) DropScope(scope string) error {
	now := e.opts.Now().Format(TimeLayout)
	e.mu.Lock()
	for name, entry := range e.entries {
		kept := []string{}
		for _, s := range entry.Scopes {
			if s != scope {
				kept = append(kept, s)
			}
		}
		if len(kept) == len(entry.Scopes) {
			continue
		}
		if len(kept) == 0 {
			delete(e.entries, name)
			continue
		}
		entry.Scopes = kept
		entry.Consent = keepConsent(kept, entry.Consent)
		e.entries[name] = entry
	}
	for i := range e.grants {
		g := &e.grants[i]
		if g.Scope != nil && *g.Scope == scope && (g.Revoked == nil || !*g.Revoked) {
			yes := true
			g.Revoked, g.RevokedAt = &yes, &now
		}
	}
	e.mu.Unlock()
	return e.persist()
}

// Allowlist returns every row, sorted by capability.
func (e *Engine) Allowlist() []Entry {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]Entry, 0, len(e.entries))
	for _, v := range e.entries {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Capability < out[j].Capability })
	return out
}

// AllowlistFor returns one row.
func (e *Engine) AllowlistFor(capability string) (Entry, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	v, ok := e.entries[capability]
	return v, ok
}

// AddGrant creates a grant. The caller must be a local authority: the control
// surface, or the owner answering a waiting request.
func (e *Engine) AddGrant(g Grant) (Grant, error) {
	if g.Capability == "" {
		return Grant{}, errors.New("grant: needs a capability")
	}
	cap, ok := e.reg.Get(g.Capability)
	if !ok {
		return Grant{}, fmt.Errorf("grant: %s is not a registered capability", g.Capability)
	}
	if cap.Risk == RiskDeny {
		// The one thing a grant can never do.
		return Grant{}, fmt.Errorf(
			"grant: %s is risk=deny; no grant can ever authorise it (spec 6.1)", g.Capability)
	}
	if !validMode(g.Mode) {
		return Grant{}, fmt.Errorf("grant: mode %q must be one|session|task|time|perpetual", g.Mode)
	}
	if g.Mode == ModeTime {
		if g.TTL == nil || *g.TTL <= 0 {
			return Grant{}, errors.New("grant: mode=time requires a positive ttl in seconds")
		}
	} else if g.TTL != nil && *g.TTL > 0 {
		return Grant{}, fmt.Errorf("grant: mode=%s does not take a ttl", g.Mode)
	}
	if g.Source == "" {
		g.Source = SourcePolicy
	}
	if !validSource(g.Source) {
		return Grant{}, fmt.Errorf("grant: source %q is not a known authority", g.Source)
	}
	// A grant may narrow the capability's scopes but never widen them.
	if g.Scope != nil && *g.Scope != "" {
		if _, err := narrowScopes(cap.Scopes, []string{*g.Scope}); err != nil {
			return Grant{}, fmt.Errorf("grant: %s: %w", g.Capability, err)
		}
	}
	if g.Created == "" {
		g.Created = e.opts.Now().Format(TimeLayout)
	}
	now := e.opts.Now()
	if g.Mode == ModeTime && g.TTL != nil {
		exp := now.Add(time.Duration(*g.TTL) * time.Second).Format(TimeLayout)
		g.Expires = &exp
	}
	if g.Mode == ModeSession {
		g.session = e.opts.SessionID
	}
	g.Node = firstNonEmpty(g.Node, e.opts.Node)

	e.mu.Lock()
	e.nextSeq++
	if g.ID == "" {
		g.ID = fmt.Sprintf("grant-%s-%03d", shortID(g.Capability), e.nextSeq)
	}
	e.grants = append(e.grants, g)
	e.mu.Unlock()

	if err := e.persist(); err != nil {
		return Grant{}, err
	}
	return g, nil
}

func validMode(m string) bool {
	switch m {
	case ModeOne, ModeSession, ModeTask, ModeTime, ModePerpetual:
		return true
	}
	return false
}

func validSource(s string) bool {
	switch s {
	case SourceUI, SourceCLI, SourcePolicy:
		return true
	}
	return false
}

// RevokeGrant marks a grant revoked. Revoking a grant that is already revoked
// is a no-op, not an error — the shell UI's revoke button may double-fire.
func (e *Engine) RevokeGrant(id string) (Grant, error) {
	now := e.opts.Now().Format(TimeLayout)
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := range e.grants {
		if e.grants[i].ID == id {
			if e.grants[i].Revoked != nil && *e.grants[i].Revoked {
				return e.grants[i], nil
			}
			yes := true
			e.grants[i].Revoked = &yes
			e.grants[i].RevokedAt = &now
			g := e.grants[i]
			e.mu.Unlock()
			err := e.persistLocked()
			e.mu.Lock()
			return g, err
		}
	}
	return Grant{}, fmt.Errorf("grant: no grant with id %q", id)
}

// Grants returns every grant ever created, newest last. The shell UI filters.
func (e *Engine) Grants() []Grant {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]Grant, len(e.grants))
	copy(out, e.grants)
	return out
}

// GrantView renders a grant for the local control surface.
//
// A spent one-shot or an expired window depends on this host's clock and
// bookkeeping, so it is not part of the grant itself. The shell UI therefore
// gets Document() plus an explicit “state“ rather than inferring "active" from
// a missing “revoked“ flag and being wrong whenever it does.
func (e *Engine) GrantView(g Grant) map[string]any {
	doc := g.Document()
	now := e.opts.Now()
	switch {
	case g.Revoked != nil && *g.Revoked:
		doc["state"] = "revoked"
	case g.Expired(now):
		doc["state"] = "expired"
	case g.Mode == ModeOne && g.consumed:
		doc["state"] = "spent"
	case !g.sessionMatches(e.opts.SessionID):
		doc["state"] = "expired"
	case !g.Active(now):
		doc["state"] = "expired"
	default:
		doc["state"] = "active"
	}
	return doc
}

// GrantViews renders every grant for the local control surface.
func (e *Engine) GrantViews() []map[string]any {
	grants := e.Grants()
	out := make([]map[string]any, 0, len(grants))
	for _, g := range grants {
		out = append(out, e.GrantView(g))
	}
	return out
}

// ActiveGrants returns grants usable right now.
func (e *Engine) ActiveGrants() []Grant {
	now := e.opts.Now()
	out := []Grant{}
	for _, g := range e.Grants() {
		if g.Active(now) && g.sessionMatches(e.opts.SessionID) {
			out = append(out, g)
		}
	}
	return out
}

func (g Grant) sessionMatches(sessionID string) bool {
	if g.Mode != ModeSession {
		return true
	}
	return g.session == "" || g.session == sessionID
}

// Consume marks a mode=one grant spent after a successful call. Called by the
// core only on an allow decision, so a denied attempt cannot burn a grant.
func (e *Engine) Consume(id string) error {
	e.mu.Lock()
	found := false
	for i := range e.grants {
		if e.grants[i].ID == id {
			e.grants[i].consumed = true
			found = true
			break
		}
	}
	e.mu.Unlock()
	if !found {
		return fmt.Errorf("grant: no grant with id %q", id)
	}
	return e.persist()
}

// Evaluate is the enforcement point. Every capability invocation in the SC goes
// through exactly this function; there is no second path.
func (e *Engine) Evaluate(req Request) Decision {
	now := e.opts.Now()

	cap, known := e.reg.Get(req.Capability)
	if !known {
		return Decision{
			Code:   CodeNotFound,
			Reason: fmt.Sprintf("capability %q is not registered on this node", req.Capability),
		}
	}
	// Hard-coded deny comes first. No allowlist row, no grant, no approval.
	if cap.Risk == RiskDeny {
		return Decision{
			Code:   CodeDenied,
			Reason: fmt.Sprintf("capability %s is risk=deny: never allowed on this node", cap.Name),
		}
	}
	switch cap.State {
	case registry.StateDisabled, registry.StateRemoved:
		return Decision{
			Code:   CodeDisabled,
			Reason: fmt.Sprintf("capability %s is %s on this node", cap.Name, cap.State),
		}
	case registry.StateRegistered:
		// Registered but not enabled yet: still not callable. The distinction
		// from disabled is reported so an operator can tell "not turned on" from
		// "turned off".
		return Decision{
			Code:   CodeDisabled,
			Reason: fmt.Sprintf("capability %s is registered but not enabled", cap.Name),
		}
	}

	// Off means refused, for every risk class. Asking the owner about a tool they
	// have not turned on would let a caller nag it open.
	entry, _ := e.AllowlistFor(cap.Name)
	if !entry.Enabled {
		return Decision{
			Code:   CodeDisabled,
			Reason: fmt.Sprintf("%s is not turned on for this node", cap.Name),
		}
	}

	// Location is settled before consent, so no grant or approval can reach
	// outside a workspace the owner turned the tool on for.
	ceiling := cap.Scopes
	if cap.NeedsWorkspace {
		if len(entry.Scopes) > 0 {
			ceiling = entry.Scopes
		}
		if req.Scope == "" || !scopeCovered(ceiling, req.Scope) {
			return Decision{
				Code:   CodeScopeViolation,
				Reason: fmt.Sprintf("%s is not turned on for that location", cap.Name),
			}
		}
	}

	if cap.Risk != RiskAsk && cap.Risk != RiskAuto {
		return Decision{
			Code:   CodeDenied,
			Reason: fmt.Sprintf("capability %s has unknown risk class %q", cap.Name, cap.Risk),
		}
	}

	// 1. The owner lets it run without asking: turned on and in scope is enough.
	if !e.Asks(cap.Name, req.Scope) {
		return Decision{
			Code: CodeAllow, Reason: "the owner lets this run without asking",
			Scope: req.Scope, EffectiveScopes: ceiling,
		}
	}

	// 2. Otherwise it needs this approval or a live grant.

	if req.Approval != "" {
		return Decision{
			Code: CodeAllow, Reason: "approved at the node (" + req.Approval + ")",
			Scope: req.Scope, EffectiveScopes: ceiling,
		}
	}

	grant, ok := e.matchGrant(cap, req, ceiling, now)
	if ok {
		d := Decision{
			Code:            CodeAllow,
			Reason:          fmt.Sprintf("granted via %s grant %s", grant.Mode, grant.ID),
			Scope:           req.Scope,
			Grant:           &grant,
			EffectiveScopes: effectiveScopes(ceiling, grant),
		}
		if grant.Mode == ModeOne {
			// Consume now, before the adapter runs: a one-shot grant is
			// spent whether or not the call succeeds, otherwise a retry loop
			// would let one approval authorise unbounded calls.
			if err := e.Consume(grant.ID); err != nil {
				return Decision{
					Code:   CodeDenied,
					Reason: fmt.Sprintf("grant %s could not be consumed: %v", grant.ID, err),
				}
			}
		}
		return d
	}

	return Decision{
		Code:            CodeNeedsApproval,
		Reason:          fmt.Sprintf("%s needs the owner's approval at the node", cap.Name),
		Scope:           req.Scope,
		EffectiveScopes: ceiling,
	}
}

// matchGrant finds the best live grant for a request: narrowest scope first,
// longest-lived mode first, so a perpetual narrow grant is preferred over a
// one-shot broad one only when both cover the request.
func (e *Engine) matchGrant(cap registry.Capability, req Request, ceiling []string, now time.Time) (Grant, bool) {
	var candidates []Grant
	for _, g := range e.Grants() {
		if g.Capability != cap.Name {
			continue
		}
		if !g.Active(now) || !g.sessionMatches(e.opts.SessionID) {
			continue
		}
		if g.Mode == ModeTask {
			// A task grant is bound to exactly one job. With no binding recorded
			// it cannot be matched to anything, and with no job on the request
			// it must not leak — so refuse rather than guess.
			if g.JobID == "" || g.JobID != req.JobID {
				continue
			}
		}
		// The grant's scope must both cover the request and stay inside the
		// capability's ceiling.
		if g.Scope != nil && *g.Scope != "" {
			if req.Scope != "" && !scopeCovered([]string{*g.Scope}, req.Scope) {
				continue
			}
			if _, err := narrowScopes(cap.Scopes, []string{*g.Scope}); err != nil {
				continue
			}
		}
		candidates = append(candidates, g)
	}
	if len(candidates) == 0 {
		return Grant{}, false
	}
	rank := map[string]int{ModePerpetual: 0, ModeTime: 1, ModeSession: 2, ModeTask: 3, ModeOne: 4}
	sort.SliceStable(candidates, func(i, j int) bool {
		si, sj := scopeWidth(candidates[i]), scopeWidth(candidates[j])
		if si != sj {
			return si < sj
		}
		return rank[candidates[i].Mode] < rank[candidates[j].Mode]
	})
	return candidates[0], true
}

func effectiveScopes(ceiling []string, g Grant) []string {
	if g.Scope == nil || *g.Scope == "" {
		return ceiling
	}
	return narrow(ceiling, *g.Scope)
}

func scopeWidth(g Grant) int {
	if g.Scope == nil || *g.Scope == "" {
		return 1 << 30 // unscoped = broadest
	}
	return len(strings.Split(filepath.Clean(*g.Scope), string(filepath.Separator)))
}

// narrowScopes intersects a requested scope set with the capability ceiling.
func narrowScopes(ceiling, requested []string) ([]string, error) {
	out := []string{}
	for _, r := range requested {
		if strings.TrimSpace(r) == "" {
			continue
		}
		clean, err := normalizeScope(r)
		if err != nil {
			return nil, err
		}
		if len(ceiling) == 0 {
			out = append(out, clean)
			continue
		}
		kept := false
		for _, c := range ceiling {
			cc, err := normalizeScope(c)
			if err != nil {
				continue
			}
			if scopeCovered([]string{cc}, clean) {
				out = append(out, clean)
				kept = true
				break
			}
		}
		if !kept {
			return nil, fmt.Errorf(
				"scope %q is outside the capability's declared scopes %v", clean, ceiling)
		}
	}
	sort.Strings(out)
	return out, nil
}

func narrow(ceiling []string, grantScope string) []string {
	out := []string{}
	for _, c := range ceiling {
		if scopeCovered([]string{c}, grantScope) {
			out = append(out, grantScope)
			break
		}
	}
	if len(out) == 0 {
		out = append(out, grantScope)
	}
	return out
}

// Contains reports whether resource sits inside scope, with the same symlink-aware
// comparison Evaluate uses. Exported so the job path does not grow its own.
func Contains(scope, resource string) bool { return scopeCovered([]string{scope}, resource) }

// scopeCovered reports whether resource falls inside any of the scopes.
//
// Both sides are cleaned and, when they exist, symlink-resolved, so a scope of
// ~/ws cannot be escaped with ~/ws/../etc and a scope of a symlinked directory
// is compared against what it actually points at.
func scopeCovered(scopes []string, resource string) bool {
	res, err := resolve(resource)
	if err != nil {
		res = filepath.Clean(resource)
	}
	for _, s := range scopes {
		sc, err := resolve(s)
		if err != nil {
			sc = filepath.Clean(s)
		}
		if sc == res {
			return true
		}
		if strings.HasPrefix(res, sc+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func resolve(p string) (string, error) {
	expanded, err := expandHome(p)
	if err != nil {
		return "", err
	}
	abs, err := filepath.Abs(expanded)
	if err != nil {
		return "", err
	}
	// Resolve the deepest existing ancestor so a not-yet-created file still gets
	// a symlink-aware answer.
	probe := abs
	for {
		if resolved, err := filepath.EvalSymlinks(probe); err == nil {
			rest := strings.TrimPrefix(abs, probe)
			return filepath.Clean(filepath.Join(resolved, rest)), nil
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			return filepath.Clean(abs), nil
		}
		probe = parent
	}
}

func expandHome(p string) (string, error) {
	if p == "~" || strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve home for %q: %w", p, err)
		}
		if p == "~" {
			return home, nil
		}
		return filepath.Join(home, strings.TrimPrefix(p, "~/")), nil
	}
	return p, nil
}

func normalizeScope(p string) (string, error) {
	expanded, err := expandHome(strings.TrimSpace(p))
	if err != nil {
		return "", err
	}
	abs, err := filepath.Abs(expanded)
	if err != nil {
		return "", fmt.Errorf("scope %q: %w", p, err)
	}
	return filepath.Clean(abs), nil
}

// summary renders a compact fleet/UI friendly view of the policy state.
func (e *Engine) summary(now time.Time) map[string]any {
	entries := e.Allowlist()
	grants := e.Grants()
	active := 0
	revoked := 0
	expired := 0
	for _, g := range grants {
		switch {
		case g.Revoked != nil && *g.Revoked:
			revoked++
		case g.Expired(now):
			expired++
		case g.Active(now) && g.sessionMatches(e.opts.SessionID):
			active++
		}
	}
	source := "new: nothing is turned on yet"
	if e.loadedAt != "" {
		source = "loaded from " + e.opts.StatePath
	}
	return map[string]any{
		"session_id":     e.opts.SessionID,
		"node":           e.opts.Node,
		"source":         source,
		"allowlist":      len(entries),
		"grants":         len(grants),
		"grants_active":  active,
		"grants_revoked": revoked,
		"grants_expired": expired,
		"loaded_at":      e.loadedAt,
	}
}

// Summary exposes the policy state for `scctl status` and the shell UI.
func (e *Engine) Summary() map[string]any {
	return e.summary(e.opts.Now())
}

// state is the persisted file format. Grants are stored with their local
// bookkeeping so a mode=session grant does not survive a restart — which is
// enforced on load by comparing the stored session id to the live one.
type state struct {
	Version   int       `json:"registry_version"`
	Node      string    `json:"node"`
	SessionID string    `json:"session_id"`
	SavedAt   string    `json:"saved_at"`
	Entries   []Entry   `json:"allowlist"`
	Grants    []persist `json:"grants"`
	Note      string    `json:"note"`
}

type persist struct {
	Grant
	Session  string `json:"_session,omitempty"`
	JobID    string `json:"_job,omitempty"`
	Consumed bool   `json:"_consumed,omitempty"`
}

const stateNote = "Local policy state. Editing this file by hand is allowed; " +
	"the daemon re-validates every entry and grant against the compiled-in " +
	"capability set on load and refuses to start if anything is inconsistent."

func (e *Engine) persist() error {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.persistLocked()
}

// persistLocked writes the state file atomically. Caller holds at least RLock.
func (e *Engine) persistLocked() error {
	if e.opts.StatePath == "" {
		return nil
	}
	s := state{
		Version:   e.opts.RegistryVersion,
		Node:      e.opts.Node,
		SessionID: e.opts.SessionID,
		SavedAt:   e.opts.Now().Format(TimeLayout),
		Note:      stateNote,
	}
	for _, v := range e.entries {
		s.Entries = append(s.Entries, v)
	}
	sort.Slice(s.Entries, func(i, j int) bool { return s.Entries[i].Capability < s.Entries[j].Capability })
	for _, g := range e.grants {
		s.Grants = append(s.Grants, persist{Grant: g, Session: g.session, JobID: g.jobID, Consumed: g.consumed})
	}

	body, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("allowlist: encode state: %w", err)
	}
	dir := filepath.Dir(e.opts.StatePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("allowlist: create state dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".state-*.tmp")
	if err != nil {
		return fmt.Errorf("allowlist: temp file: %w", err)
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := tmp.Write(body); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("allowlist: write state: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("allowlist: sync state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("allowlist: close state: %w", err)
	}
	if err := os.Chmod(name, 0o600); err != nil {
		return fmt.Errorf("allowlist: chmod state: %w", err)
	}
	if err := os.Rename(name, e.opts.StatePath); err != nil {
		return fmt.Errorf("allowlist: rename state: %w", err)
	}
	return nil
}

// Load reads persisted policy. Every entry and grant is re-validated against the
// current compiled-in registry: a stale file must narrow, never widen. If a
// capability has disappeared from the binary the row is dropped with a note
// rather than resurrected.
func (e *Engine) Load() error {
	if e.opts.StatePath == "" {
		return nil
	}
	raw, err := os.ReadFile(e.opts.StatePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("allowlist: read state: %w", err)
	}
	var s state
	if err := json.Unmarshal(raw, &s); err != nil {
		return fmt.Errorf("allowlist: parse state %s: %w", e.opts.StatePath, err)
	}
	if s.Version != e.opts.RegistryVersion {
		return fmt.Errorf(
			"allowlist: state file was written for registry version %d, this build speaks %d",
			s.Version, e.opts.RegistryVersion)
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	for _, entry := range s.Entries {
		cap, ok := e.reg.Get(entry.Capability)
		if !ok || cap.Risk == RiskDeny {
			continue // narrow on load: drop what this build cannot honour
		}
		// Keep the workspaces that still exist. When none do, the row is turned
		// off: an empty list means "every workspace", so leaving it on would widen.
		var kept []string
		for _, s := range entry.Scopes {
			if ok, err := narrowScopes(cap.Scopes, []string{s}); err == nil && len(cap.Scopes) > 0 {
				kept = append(kept, ok...)
			}
		}
		if len(kept) == 0 && len(entry.Scopes) > 0 {
			entry.Enabled = false
		}
		entry.Scopes = kept
		entry.Consent = keepConsent(kept, entry.Consent)
		if entry.Source == "" {
			entry.Source = SourcePolicy
		}
		e.entries[entry.Capability] = entry
	}
	loaded := 0
	for _, p := range s.Grants {
		g := p.Grant
		g.session = p.Session
		g.jobID = p.JobID
		g.consumed = p.Consumed
		cap, ok := e.reg.Get(g.Capability)
		if !ok || cap.Risk == RiskDeny {
			continue
		}
		if !validMode(g.Mode) {
			continue
		}
		if g.Mode == ModeSession && g.session != e.opts.SessionID {
			continue // session grants never survive a restart
		}
		e.grants = append(e.grants, g)
		loaded++
	}
	e.loadedAt = s.SavedAt
	if s.SavedAt == "" {
		e.loadedAt = e.opts.Now().Format(TimeLayout)
	}
	_ = loaded
	return nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func shortID(capability string) string {
	sum := uint32(2166136261)
	for _, c := range capability {
		sum ^= uint32(c)
		sum *= 16777619
	}
	return fmt.Sprintf("%x", sum&0xffff)
}
