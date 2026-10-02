package registry

import (
	"context"
	"strings"
	"testing"
)

func tool(name, risk string, scopes []string, props map[string]any) Capability {
	schema := map[string]any{}
	if props != nil {
		schema["properties"] = props
	}
	return Capability{
		Name: name, Version: "1.0.0", Kind: KindTool, Risk: risk,
		Schema: schema, Scopes: scopes, State: StateRegistered,
	}
}

func TestRegisterRejectsBadMetadata(t *testing.T) {
	cases := map[string]Capability{
		"no name":    {Version: "1.0.0", Kind: KindTool, Risk: RiskAuto, Schema: map[string]any{}},
		"no version": {Name: "a.b", Kind: KindTool, Risk: RiskAuto, Schema: map[string]any{}},
		"no kind":    {Name: "a.b", Version: "1.0.0", Risk: RiskAuto, Schema: map[string]any{}},
		"bad risk":   {Name: "a.b", Version: "1.0.0", Kind: KindTool, Risk: "meh", Schema: map[string]any{}},
		"no schema":  {Name: "a.b", Version: "1.0.0", Kind: KindTool, Risk: RiskAuto},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if err := New().Register(c); err == nil {
				t.Fatal("expected a validation error")
			}
		})
	}
}

func TestRegisterRejectsAnUncompilableArgumentSchema(t *testing.T) {
	reg := New()
	c := tool("files.read", RiskAuto, nil, map[string]any{
		"path": map[string]any{"type": 42}, // not a valid JSON Schema type
	})
	if err := reg.Register(c); err == nil {
		t.Fatal("a capability whose argument schema does not compile must not register")
	}
}

func TestValidateArgsEnforcesTheDeclaredSchema(t *testing.T) {
	reg := New()
	c := tool("files.read", RiskAuto, nil, map[string]any{
		"path":      map[string]any{"type": "string", "minLength": float64(1)},
		"max_bytes": map[string]any{"type": "integer", "minimum": float64(1)},
	})
	c.Schema["required"] = []any{"path"}
	if err := reg.Register(c); err != nil {
		t.Fatal(err)
	}
	if err := reg.ValidateArgs("files.read", map[string]any{"path": "/tmp/x"}); err != nil {
		t.Fatalf("valid args rejected: %v", err)
	}
	if err := reg.ValidateArgs("files.read", map[string]any{}); err == nil {
		t.Fatal("missing required argument must be rejected")
	}
	if err := reg.ValidateArgs("files.read", map[string]any{"path": 7}); err == nil {
		t.Fatal("wrong argument type must be rejected")
	}
	// Free-form arguments are the thing the whole system exists to prevent.
	if err := reg.ValidateArgs("files.read", map[string]any{
		"path": "/tmp/x", "shell": "rm -rf /",
	}); err == nil {
		t.Fatal("an undeclared argument must be rejected (additionalProperties:false)")
	}
}

func TestLifecycleTransitions(t *testing.T) {
	reg := New()
	if err := reg.Register(tool("a.b", RiskAuto, nil, nil)); err != nil {
		t.Fatal(err)
	}
	steps := []string{StateEnabled, StateDeprecated, StateDisabled, StateEnabled, StateRemoved, StateRegistered}
	for i := 0; i+1 < len(steps); i++ {
		if err := reg.SetState("a.b", steps[i+1]); err != nil {
			t.Fatalf("%s → %s: %v", steps[i], steps[i+1], err)
		}
		c, _ := reg.Get("a.b")
		if c.State != steps[i+1] {
			t.Fatalf("state = %q, want %q", c.State, steps[i+1])
		}
	}
}

func TestDeprecateStampsTheTimestampAndEnableClearsIt(t *testing.T) {
	reg := New()
	if err := reg.Register(tool("a.b", RiskAuto, nil, nil)); err != nil {
		t.Fatal(err)
	}
	_ = reg.SetState("a.b", StateEnabled)
	if err := reg.SetState("a.b", StateDeprecated); err != nil {
		t.Fatal(err)
	}
	c, _ := reg.Get("a.b")
	if c.DeprecatedAt == nil || *c.DeprecatedAt == "" {
		t.Fatal("deprecate must stamp deprecated_at")
	}
	if err := reg.SetState("a.b", StateEnabled); err != nil {
		t.Fatal(err)
	}
	c, _ = reg.Get("a.b")
	if c.DeprecatedAt != nil {
		t.Fatal("re-enabling must clear deprecated_at")
	}
}

func TestIllegalTransitionIsRejected(t *testing.T) {
	reg := New()
	if err := reg.Register(tool("a.b", RiskAuto, nil, nil)); err != nil {
		t.Fatal(err)
	}
	_ = reg.SetState("a.b", StateEnabled)
	if err := reg.SetState("a.b", StateRemoved); err != nil {
		t.Fatal(err)
	}
	// completed is not a state; and removed → enabled is not a legal edge.
	if err := reg.SetState("a.b", "enabled-ish"); err == nil {
		t.Fatal("an unknown state must be rejected")
	}
	if err := reg.SetState("a.b", StateEnabled); err == nil {
		t.Fatal("removed → enabled must be rejected; re-register instead")
	}
}

func TestReregisteringADifferentDefinitionIsRejected(t *testing.T) {
	reg := New()
	if err := reg.Register(tool("a.b", RiskAuto, nil, nil)); err != nil {
		t.Fatal(err)
	}
	changed := tool("a.b", RiskAsk, nil, nil)
	if err := reg.Register(changed); err == nil {
		t.Fatal("re-registering a capability with a different definition must be rejected")
	}
	// Same definition again (hot reload) is fine.
	if err := reg.Register(tool("a.b", RiskAuto, nil, nil)); err != nil {
		t.Fatalf("idempotent re-registration should succeed: %v", err)
	}
}

func TestReRegisteringANewVersionRequiresDeprecation(t *testing.T) {
	reg := New()
	if err := reg.Register(tool("a.b", RiskAuto, nil, nil)); err != nil {
		t.Fatal(err)
	}
	c := tool("a.b", RiskAuto, nil, nil)
	c.Version = "2.0.0"
	err := reg.Register(c)
	if err == nil {
		t.Fatal("a version bump must not silently replace the surface the fleet knows")
	}
	if !strings.Contains(err.Error(), "deprecate") {
		t.Fatalf("error should say what to do: %v", err)
	}
}

func TestHashIsStableAcrossRegistrationOrder(t *testing.T) {
	a := New()
	b := New()
	for _, reg := range []*Registry{a, b} {
		if err := reg.Register(tool("files.read", RiskAuto, []string{"/ws"}, nil)); err != nil {
			t.Fatal(err)
		}
		if err := reg.Register(tool("sys.info", RiskAuto, nil, nil)); err != nil {
			t.Fatal(err)
		}
	}
	// Register in the opposite order into a third registry.
	c := New()
	if err := c.Register(tool("sys.info", RiskAuto, nil, nil)); err != nil {
		t.Fatal(err)
	}
	if err := c.Register(tool("files.read", RiskAuto, []string{"/ws"}, nil)); err != nil {
		t.Fatal(err)
	}
	if a.Hash() != b.Hash() || a.Hash() != c.Hash() {
		t.Fatalf("hash depends on load order: %s %s %s", a.Hash(), b.Hash(), c.Hash())
	}
}

func TestHashChangesWithTheSurface(t *testing.T) {
	reg := New()
	if err := reg.Register(tool("files.read", RiskAuto, []string{"/ws"}, nil)); err != nil {
		t.Fatal(err)
	}
	before := reg.Hash()
	if err := reg.SetState("files.read", StateEnabled); err != nil {
		t.Fatal(err)
	}
	if reg.Hash() == before {
		t.Fatal("enabling a capability must change the advertised hash")
	}
}

func TestAttachRequiresRegistration(t *testing.T) {
	reg := New()
	if err := reg.Attach("nope", stub{}); err == nil {
		t.Fatal("attaching to an unregistered capability must fail")
	}
	if err := reg.Register(tool("a.b", RiskAuto, nil, nil)); err != nil {
		t.Fatal(err)
	}
	if err := reg.Attach("a.b", nil); err == nil {
		t.Fatal("a nil adapter must be rejected")
	}
	if err := reg.Attach("a.b", stub{}); err != nil {
		t.Fatal(err)
	}
	if _, ok := reg.Adapter("a.b"); !ok {
		t.Fatal("adapter should be retrievable")
	}
}

func TestUsableStates(t *testing.T) {
	if !(Capability{State: StateEnabled}).Usable() {
		t.Error("enabled must be usable")
	}
	if !(Capability{State: StateRegistered}).Usable() {
		t.Error("registered must be usable")
	}
	for _, s := range []string{StateDisabled, StateRemoved, StateDeprecated} {
		if (Capability{State: s}).Usable() {
			t.Errorf("%s must not be usable", s)
		}
	}
}

func TestDocumentOmitsEmptyOptionalFields(t *testing.T) {
	c := tool("a.b", RiskAuto, nil, nil)
	c.State = StateEnabled
	doc := c.Document()
	if _, ok := doc["scopes"]; ok {
		t.Error("empty scopes should be omitted")
	}
	if _, ok := doc["deprecated_at"]; ok {
		t.Error("absent deprecation should be omitted")
	}
	if doc["name"] != "a.b" || doc["state"] != StateEnabled {
		t.Errorf("document = %v", doc)
	}
}

type stub struct{}

func (stub) Invoke(_ context.Context, _ Context, _ map[string]any) (any, error) {
	return nil, nil
}
