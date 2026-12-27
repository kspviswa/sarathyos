// Package registry is the SC's capability registry — the catalogue of every
// thing this node is willing to do, and the only door anything else can go
// through (SARATHY_CLIENTS_SPEC.md section 6: "A capability is the atomic unit
// of SC behaviour. Nothing executes outside a registered capability").
//
// Lifecycle (spec section 6.3):
//
//	register → enable → (deprecate) → disable → remove
//
// Capabilities are compiled-in adapters for v1 (spec section 13, open question 1
// — deliberately resolved in favour of "compiled-in is simpler and safer"). The
// lifecycle, validation and hashing are identical to what a Go-plugin loader
// would need, so adding one later does not touch the core.
package registry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// TimeLayout matches the protocol envelope timestamp encoding.
const TimeLayout = time.RFC3339

// Risk classes (spec section 6.1).
const (
	RiskAuto = "auto" // read-only / safe
	RiskAsk  = "ask"  // write / sensitive / external effect
	RiskDeny = "deny" // never allowed, regardless of grant — hard-coded
)

// Capability states (spec section 6.3).
const (
	StateRegistered = "registered"
	StateEnabled    = "enabled"
	StateDeprecated = "deprecated"
	StateDisabled   = "disabled"
	StateRemoved    = "removed"
)

// Kinds.
const (
	KindTool    = "tool"
	KindJob     = "job"
	KindService = "service"
)

// Adapter executes one capability. It receives arguments that have already
// passed the capability's own JSON schema and the node's scope policy.
//
// An Adapter never decides *whether* it may run — that is the allowlist
// engine's job, and it runs first. Implementations may assume they are
// authorised for the scope they are handed.
type Adapter interface {
	// Invoke executes the capability. Returning an error maps to a failed
	// tool.result; adapters should use ErrInvalidArgument for bad input.
	//
	// The context.Context is the call's deadline (derived from tool.call's
	// timeout_ms, capped by the daemon). A well-behaved adapter honours it.
	Invoke(gctx context.Context, ctx Context, args map[string]any) (any, error)
}

// Context is the execution context handed to an Adapter. Kept minimal on
// purpose: an Adapter must not be able to reach the gateway socket, the
// keyring, or the allowlist. Everything it needs is here.
type Context struct {
	Node string
	Call string
	// Job is the A2A job id when the call came from a job, else "".
	Job string
	// Scope is the workspace root the call was authorised for. Path arguments are
	// relative to it, and adapters re-verify containment (defence in depth).
	Scope string
	// Excluded are paths the owner keeps out of every tool's reach.
	Excluded []string
}

// Errors an Adapter can return to produce a specific tool.result code.
var (
	// ErrInvalidArgument maps to code invalid_arguments.
	ErrInvalidArgument = errors.New("invalid arguments")
	// ErrScopeViolation maps to code scope_violation. Adapters return this when
	// the requested resource falls outside the authorised scope even though the
	// engine allowed the call (e.g. a path inside a scope root but resolving
	// through a symlink to somewhere else).
	ErrScopeViolation = errors.New("scope violation")
	// ErrDisabled maps to code disabled: the node cannot offer this tool as it is
	// set up now, and asking the owner to approve would not help.
	ErrDisabled = errors.New("disabled")
	// ErrNotFound maps to code not_found.
	ErrNotFound = errors.New("not found")
)

// Capability is the spec section 6 capability document. Field names and json
// tags are the contract with protos/capability.schema.json.
type Capability struct {
	Name    string         `json:"name"`
	Version string         `json:"version"`
	Kind    string         `json:"kind"`
	Risk    string         `json:"risk"`
	Schema  map[string]any `json:"schema"`
	// Output describes what the capability returns. It is advertised, not enforced.
	Output map[string]any `json:"output,omitempty"`
	// NeedsWorkspace says the capability acts inside a workspace. It is explicit
	// because an empty Scopes used to mean "no limit": a node with no workspaces
	// configured then served any file on the machine.
	NeedsWorkspace bool     `json:"needs_workspace,omitempty"`
	Scopes         []string `json:"scopes,omitempty"`
	// KeepsOut says the capability can be held out of excluded folders. One that
	// cannot is unavailable in a workspace that has any; false is the safe default.
	KeepsOut bool `json:"-"`
	// Provider is the software behind the capability, as detected on this node.
	Provider        string  `json:"provider,omitempty"`
	ProviderVersion string  `json:"provider_version,omitempty"`
	State           string  `json:"state"`
	DeprecatedAt    *string `json:"deprecated_at"`
	Title           string  `json:"title,omitempty"`
	Description     string  `json:"description,omitempty"`
}

// Usable reports whether the capability may be invoked right now.
func (c Capability) Usable() bool {
	return c.State == StateEnabled || c.State == StateRegistered
}

// Offer renders the capability as the gateway sees it (protos/capability.schema.json).
// It names workspaces, never paths: where things live on this machine is not the
// gateway's business.
func (c Capability) Offer(workspaces []string) map[string]any {
	output := c.Output
	if output == nil {
		output = map[string]any{"type": "object"}
	}
	doc := map[string]any{
		"name": c.Name, "version": c.Version, "kind": c.Kind, "risk": c.Risk,
		"input": argsSchema(c.Schema), "output": output,
	}
	if c.NeedsWorkspace {
		doc["workspaces"] = workspaces
	}
	if c.Title != "" {
		doc["title"] = c.Title
	}
	if c.Description != "" {
		doc["description"] = c.Description
	}
	if c.Provider != "" {
		provider := map[string]any{"name": c.Provider}
		if c.ProviderVersion != "" {
			provider["version"] = c.ProviderVersion
		}
		doc["provider"] = provider
	}
	return doc
}

// argsSchema completes a declared argument schema: an object with no extras.
func argsSchema(schema map[string]any) map[string]any {
	doc := map[string]any{"type": "object", "additionalProperties": false}
	for k, v := range schema {
		doc[k] = v
	}
	return doc
}

// Document renders the capability for the local control surface.
func (c Capability) Document() map[string]any {
	doc := map[string]any{
		"name":    c.Name,
		"version": c.Version,
		"kind":    c.Kind,
		"risk":    c.Risk,
		"schema":  c.Schema,
		"state":   c.State,
	}
	if c.Scopes != nil {
		doc["scopes"] = c.Scopes
	}
	if c.DeprecatedAt != nil {
		doc["deprecated_at"] = *c.DeprecatedAt
	}
	if c.Title != "" {
		doc["title"] = c.Title
	}
	if c.Description != "" {
		doc["description"] = c.Description
	}
	return doc
}

// SchemaValidator checks a capability's arguments against its declared JSON
// schema. Schemas are compiled once at registration.
type SchemaValidator interface {
	Validate(capability string, args map[string]any) error
}

// Registry holds capabilities and their adapters.
type Registry struct {
	mu       sync.RWMutex
	caps     map[string]*Capability
	adapters map[string]Adapter
	valid    map[string]*jsonschema.Schema
	order    []string // registration order, for stable hashes
}

// New returns an empty registry.
func New() *Registry {
	return &Registry{
		caps:     map[string]*Capability{},
		adapters: map[string]Adapter{},
		valid:    map[string]*jsonschema.Schema{},
	}
}

var validRisk = map[string]bool{RiskAuto: true, RiskAsk: true, RiskDeny: true}
var validState = map[string]bool{
	StateRegistered: true, StateEnabled: true, StateDeprecated: true,
	StateDisabled: true, StateRemoved: true,
}

// Register adds a capability in state `registered` and compiles its argument
// schema. Re-registering an existing name with different fields is an error:
// capabilities are immutable once the fleet has seen them; use Deprecate +
// register under a new version instead.
func (r *Registry) Register(c Capability) error {
	if err := r.validateMeta(c); err != nil {
		return err
	}
	schema, err := compileArgs(c.Schema, c.Name)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if prev, ok := r.caps[c.Name]; ok {
		if prev.Version != c.Version {
			return fmt.Errorf(
				"registry: %s already registered at version %s; deprecate it before registering %s",
				c.Name, prev.Version, c.Version)
		}
		// Idempotent re-registration (plugin hot reload) is fine; a conflicting
		// definition is not. The lifecycle state is excluded from the comparison:
		// state moves through SetState, and a reload must not look like a
		// redefinition.
		if !sameDefinition(*prev, c) {
			return fmt.Errorf(
				"registry: %s is already registered with a different definition "+
					"(risk/schema/scopes are immutable once registered)", c.Name)
		}
		return nil
	}
	cp := c
	if cp.State == "" {
		cp.State = StateRegistered
	}
	r.caps[c.Name] = &cp
	r.valid[c.Name] = schema
	r.order = append(r.order, c.Name)
	return nil
}

func (r *Registry) validateMeta(c Capability) error {
	switch {
	case c.Name == "":
		return errors.New("registry: capability needs a name")
	case c.Version == "":
		return fmt.Errorf("registry: %s needs a version", c.Name)
	case c.Kind == "":
		return fmt.Errorf("registry: %s needs a kind", c.Kind)
	case !validRisk[c.Risk]:
		return fmt.Errorf("registry: %s has risk %q; want auto|ask|deny", c.Name, c.Risk)
	case !c.NeedsWorkspace && len(c.Scopes) > 0:
		return fmt.Errorf("registry: %s has scopes but does not declare that it needs a workspace", c.Name)
	case c.Schema == nil:
		return fmt.Errorf("registry: %s needs an argument schema", c.Name)
	}
	return nil
}

// sameDefinition compares everything except the lifecycle state, which moves
// independently of the definition.
func sameDefinition(a, b Capability) bool {
	normalise := func(c Capability) string {
		c.State = ""
		c.DeprecatedAt = nil
		raw, _ := json.Marshal(c)
		return string(raw)
	}
	return normalise(a) == normalise(b)
}

// compileArgs compiles the capability argument schema. Schemas are declared
// inline (no $ref across files), so a fresh compiler per capability is both
// cheap and hermetic — and it means a capability can never accidentally reach
// the network or depend on another capability's schema.
func compileArgs(schema map[string]any, name string) (*jsonschema.Schema, error) {
	doc := argsSchema(schema)
	doc["$schema"] = "https://json-schema.org/draft/2020-12/schema"
	doc["$id"] = "https://sarathy.local/capabilities/" + name + ".args.json"

	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	if err := compiler.AddResource(doc["$id"].(string), doc); err != nil {
		return nil, fmt.Errorf("registry: %s argument schema rejected: %w", name, err)
	}
	compiled, err := compiler.Compile(doc["$id"].(string))
	if err != nil {
		return nil, fmt.Errorf("registry: %s argument schema does not compile: %w", name, err)
	}
	return compiled, nil
}

// Attach binds an adapter to a registered capability.
func (r *Registry) Attach(name string, a Adapter) error {
	if a == nil {
		return fmt.Errorf("registry: nil adapter for %s", name)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.caps[name]; !ok {
		return fmt.Errorf("registry: %s is not registered", name)
	}
	r.adapters[name] = a
	return nil
}

// Adapter returns the adapter for a capability.
func (r *Registry) Adapter(name string) (Adapter, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	a, ok := r.adapters[name]
	return a, ok
}

// Get returns a copy of a capability.
func (r *Registry) Get(name string) (Capability, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.caps[name]
	if !ok {
		return Capability{}, false
	}
	return *c, true
}

// SetScopes replaces the ceiling of every capability that works in a workspace.
// Only the owner's folder changes call it; no gateway message leads here.
func (r *Registry) SetScopes(scopes []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.caps {
		if c.NeedsWorkspace {
			c.Scopes = append([]string{}, scopes...)
		}
	}
}

// List returns every capability in registration order.
func (r *Registry) List() []Capability {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Capability, 0, len(r.order))
	for _, n := range r.order {
		if c, ok := r.caps[n]; ok {
			out = append(out, *c)
		}
	}
	return out
}

// SetState moves a capability through the lifecycle. Transitions are explicit
// and validated so a typo cannot silently make a capability unusable — or worse,
// silently usable.
func (r *Registry) SetState(name, state string) error {
	if !validState[state] {
		return fmt.Errorf("registry: %q is not a capability state", state)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.caps[name]
	if !ok {
		return fmt.Errorf("registry: %s is not registered", name)
	}
	if !allowedTransition(c.State, state) {
		return fmt.Errorf("registry: %s cannot go %s → %s", name, c.State, state)
	}
	c.State = state
	if state == StateDeprecated && c.DeprecatedAt == nil {
		now := time.Now().UTC().Format(TimeLayout)
		c.DeprecatedAt = &now
	}
	if state == StateEnabled || state == StateRegistered {
		c.DeprecatedAt = nil
	}
	return nil
}

// allowedTransition encodes register → enable → (deprecate) → disable → remove.
func allowedTransition(from, to string) bool {
	if from == to {
		return true
	}
	allowed := map[string][]string{
		StateRegistered: {StateEnabled, StateDisabled, StateDeprecated, StateRemoved},
		StateEnabled:    {StateDeprecated, StateDisabled, StateRemoved},
		StateDeprecated: {StateEnabled, StateDisabled, StateRemoved},
		StateDisabled:   {StateEnabled, StateRemoved, StateDeprecated},
		StateRemoved:    {StateRegistered},
	}
	for _, s := range allowed[from] {
		if s == to {
			return true
		}
	}
	return false
}

// ValidateArgs checks arguments against the capability's declared schema.
// Unknown arguments are rejected: the schema registry is the single source of
// truth and free-form arguments are exactly what it forbids.
func (r *Registry) ValidateArgs(name string, args map[string]any) error {
	r.mu.RLock()
	schema, ok := r.valid[name]
	r.mu.RUnlock()
	if !ok {
		return fmt.Errorf("registry: %s has no compiled argument schema", name)
	}
	if args == nil {
		args = map[string]any{}
	}
	if err := schema.Validate(args); err != nil {
		return fmt.Errorf("%s: %s", name, shorten(err.Error()))
	}
	return nil
}

// shorten collapses a multi-line jsonschema error into one line for a
// tool.result error field.
func shorten(msg string) string {
	msg = strings.ReplaceAll(msg, "\n", "; ")
	for strings.Contains(msg, ";  ") {
		msg = strings.ReplaceAll(msg, ";  ", "; ")
	}
	return strings.TrimSpace(msg)
}

// Documents renders every capability as its wire object, for the hello snapshot
// and the capability.update frame.
func (r *Registry) Documents() []map[string]any {
	list := r.List()
	out := make([]map[string]any, 0, len(list))
	for _, c := range list {
		out = append(out, c.Document())
	}
	return out
}
