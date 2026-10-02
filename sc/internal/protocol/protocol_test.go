package protocol

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// findProtos locates protos/ relative to this test file (sc/internal/protocol →
// ../../../protos) or via SC_PROTOS_DIR.
func findProtos(t *testing.T) string {
	t.Helper()
	if d := os.Getenv("SC_PROTOS_DIR"); d != "" {
		return d
	}
	dir, err := filepath.Abs(filepath.Join("..", "..", "..", "protos"))
	if err != nil {
		t.Fatalf("resolve protos: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "registry.json")); err != nil {
		t.Skipf("protos/ not found at %s (set SC_PROTOS_DIR)", dir)
	}
	return dir
}

func testRegistry(t *testing.T) *Registry {
	t.Helper()
	reg, err := LoadRegistry(findProtos(t))
	if err != nil {
		t.Fatalf("LoadRegistry: %v", err)
	}
	return reg
}

func TestRegistryLoadsEveryDeclaredMessage(t *testing.T) {
	reg := testRegistry(t)
	if reg.Version() != RegistryVersion {
		t.Fatalf("registry version = %d, want %d", reg.Version(), RegistryVersion)
	}
	types := reg.Types()
	// The full dispatch table from spec section 5.3. This list is the contract:
	// a type added to protos/registry.json without a Go constant would silently
	// never be dispatchable, so assert the count and every name.
	want := []MessageType{
		TypeHello, TypeHeartbeat, TypeCapabilityUpd,
		TypeNodeList, TypeNodeAdd, TypeNodeRevoke, TypePairRequest, TypePairConfirm,
		TypeToolCall, TypeToolResult, TypeToolStream,
		TypeJobSubmit, TypeJobStatus, TypeJobEvents, TypeJobCancel, TypeJobArtifact,
		TypeSvcRegister, TypeSvcProxy,
		TypeApprovalRequest, TypeApprovalResp,
	}
	if len(types) != len(want) {
		t.Fatalf("registry has %d types, want %d: %v", len(types), len(want), types)
	}
	for _, w := range want {
		if !reg.Known(w) {
			t.Errorf("registry is missing %q", w)
		}
	}
	for _, got := range types {
		if _, ok := reg.Direction(got); !ok {
			t.Errorf("type %q has no direction", got)
		}
	}
}

func TestRegistryDirectionsMatchTheSpec(t *testing.T) {
	reg := testRegistry(t)
	cases := map[MessageType]string{
		TypeHello:           DirOutbound,
		TypeHeartbeat:       DirOutbound,
		TypePairRequest:     DirOutbound,
		TypeToolCall:        DirInbound,
		TypePairConfirm:     DirInbound,
		TypeJobSubmit:       DirInbound,
		TypeApprovalRequest: DirBoth,
		TypeApprovalResp:    DirBoth,
	}
	for mt, want := range cases {
		got, ok := reg.Direction(mt)
		if !ok {
			t.Fatalf("%s: no direction", mt)
		}
		if got != want {
			t.Errorf("%s direction = %q, want %q", mt, got, want)
		}
	}
	if reg.AcceptsInbound(TypeHello) {
		t.Error("hello must not be accepted inbound: the SC originates it")
	}
	if !reg.AcceptsInbound(TypeToolCall) {
		t.Error("tool.call must be accepted inbound")
	}
}

func TestValidateBytesRejectsUnknownType(t *testing.T) {
	reg := testRegistry(t)
	raw := []byte(`{"v":1,"type":"not.a.type","id":"m1","node":"n","ts":"2026-10-02T00:00:00Z","payload":{}}`)
	err := reg.ValidateBytes(raw)
	if err == nil {
		t.Fatal("unknown type must be rejected (spec 5.3: drop + error reply)")
	}
	if _, ok := err.(ErrUnknownType); !ok {
		t.Fatalf("error = %T (%v), want ErrUnknownType", err, err)
	}
}

func TestValidateBytesRejectsFreeFormFields(t *testing.T) {
	reg := testRegistry(t)
	// additionalProperties:false at every level — a free-form field is a
	// protocol error, not something to ignore.
	raw := []byte(`{"v":1,"type":"heartbeat","id":"m1","node":"n","ts":"2026-10-02T00:00:00Z","payload":{"uptime_s":1},"extra":true}`)
	if err := reg.ValidateBytes(raw); err == nil {
		t.Fatal("an unknown envelope field must be rejected")
	}
}

func TestValidateBytesRejectsWrongEnvelopeVersion(t *testing.T) {
	reg := testRegistry(t)
	raw := []byte(`{"v":2,"type":"heartbeat","id":"m1","node":"n","ts":"2026-10-02T00:00:00Z","payload":{"uptime_s":1}}`)
	err := reg.ValidateBytes(raw)
	if err == nil {
		t.Fatal("envelope v2 must be rejected by a v1 build")
	}
}

func TestValidateBytesRejectsBadTimestamp(t *testing.T) {
	reg := testRegistry(t)
	raw := []byte(`{"v":1,"type":"heartbeat","id":"m1","node":"n","ts":"yesterday","payload":{"uptime_s":1}}`)
	if err := reg.ValidateBytes(raw); err == nil {
		t.Fatal("a non-RFC3339 timestamp must be a protocol error, not a parse surprise")
	}
}

func TestValidateBytesRequiresPayloadFields(t *testing.T) {
	reg := testRegistry(t)
	// tool.call without capability/arguments.
	raw := []byte(`{"v":1,"type":"tool.call","id":"m1","node":"n","ts":"2026-10-02T00:00:00Z","payload":{"call_id":"c1"}}`)
	err := reg.ValidateBytes(raw)
	if err == nil {
		t.Fatal("tool.call without capability must be rejected")
	}
	invalid, ok := err.(ErrInvalidEnvelope)
	if !ok {
		t.Fatalf("error = %T (%v), want ErrInvalidEnvelope", err, err)
	}
	if !strings.Contains(invalid.Reason, "capability") {
		t.Errorf("reason %q should name the missing field", invalid.Reason)
	}
}

func TestCodecRoundTrip(t *testing.T) {
	reg := testRegistry(t)
	codec := NewCodec(reg, "node-a")

	env, err := codec.NewMsg(TypeHello, "m-1", HelloPayload{
		Node: "node-a", Name: "test", Version: "0.1.0",
		CapabilitiesHas: "sha256:0123456789abcdef",
	})
	if err != nil {
		t.Fatalf("NewMsg: %v", err)
	}
	if env.Node != "node-a" {
		t.Errorf("envelope node = %q, want node-a", env.Node)
	}
	raw, err := codec.Encode(env)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	back, err := codec.Decode(raw)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if back.Type != TypeHello || back.ID != "m-1" {
		t.Fatalf("round trip lost fields: %+v", back)
	}
	var p HelloPayload
	if err := json.Unmarshal(back.Payload, &p); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if p.Name != "test" || p.Version != "0.1.0" {
		t.Fatalf("payload = %+v", p)
	}
}

func TestCodecRejectsForeignNode(t *testing.T) {
	reg := testRegistry(t)
	codec := NewCodec(reg, "node-a")
	raw := []byte(`{"v":1,"type":"heartbeat","id":"m1","node":"node-b","ts":"2026-10-02T00:00:00Z","payload":{"uptime_s":1}}`)
	if _, err := codec.Decode(raw); err == nil {
		t.Fatal("a frame addressed to another node must be rejected")
	} else if _, ok := err.(ErrUnknownNode); !ok {
		t.Fatalf("error = %T (%v), want ErrUnknownNode", err, err)
	}
}

func TestCodecRefusesToEmitAnInvalidFrame(t *testing.T) {
	reg := testRegistry(t)
	codec := NewCodec(reg, "node-a")
	// capabilities_hash has minLength 8; an empty value must not reach the wire.
	_, err := codec.NewMsg(TypeHello, "m-1", HelloPayload{Node: "node-a", Version: "0.1.0"})
	if err == nil {
		t.Fatal("encode-time validation must reject an out-of-schema payload")
	}
}

func TestKeyProofIsAHash(t *testing.T) {
	key := "sc-abcdef0123456789"
	proof := KeyProof(key)
	if proof == key {
		t.Fatal("KeyProof must not return the key itself")
	}
	if len(proof) != 64 {
		t.Fatalf("KeyProof length = %d, want 64 hex chars (sha256)", len(proof))
	}
	if KeyProof(key) != proof {
		t.Fatal("KeyProof must be deterministic")
	}
	if KeyProof(key+"x") == proof {
		t.Fatal("KeyProof must depend on the key")
	}
}

func TestNewIDIsUnique(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		id := NewID()
		if seen[id] {
			t.Fatalf("duplicate id %q", id)
		}
		seen[id] = true
	}
}

func TestGrantSchemaRequiresTTLForTimeMode(t *testing.T) {
	reg := testRegistry(t)
	doc := map[string]any{
		"capability": "files.write",
		"mode":       "time",
		"created":    "2026-10-02T00:00:00Z",
		"revoked":    false,
	}
	if err := reg.ValidateGrant(doc); err == nil {
		t.Fatal("mode=time without ttl must be rejected (protos/grant.schema.json)")
	}
	ttl := 300
	doc["ttl"] = ttl
	if err := reg.ValidateGrant(doc); err != nil {
		t.Fatalf("mode=time with ttl must validate: %v", err)
	}
}

func TestCapabilitySchemaRejectsBadRisk(t *testing.T) {
	reg := testRegistry(t)
	doc := map[string]any{
		"name":    "files.read",
		"version": "1.0.0",
		"kind":    "tool",
		"risk":    "probably-fine",
		"schema":  map[string]any{},
		"state":   "enabled",
	}
	if err := reg.ValidateCapability(doc); err == nil {
		t.Fatal("an unknown risk class must be rejected")
	}
}

func TestRegistryVersionMismatchIsFatal(t *testing.T) {
	dir := t.TempDir()
	body := `{"registry_version": 99, "envelope":"e.json", "dispatch":"m.json",
	  "capability":"c.json", "grant":"g.json", "messages":{}}`
	if err := os.WriteFile(filepath.Join(dir, "registry.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRegistry(dir); err == nil {
		t.Fatal("a registry version mismatch must be fatal, not a warning")
	}
}
