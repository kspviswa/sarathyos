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
	// The full table from docs/PROTOCOL.md section 5. This list is the contract:
	// a type added to protos/registry.json without a Go constant would silently
	// never be dispatchable, so assert the count and every name.
	want := []MessageType{
		TypeAuthHello, TypeAuthChallenge, TypeAuthProof, TypeAuthResult,
		TypeCapabilityUpd, TypeHeartbeat, TypeToolCall, TypeToolResult,
		TypeJobSubmit, TypeJobStatus, TypeJobEvents, TypeJobCancel,
		TypeApprovalRequest, TypeApprovalUpdate,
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

// What a gateway may send is the whole of its power over a node. In particular it
// has no way to answer an approval.
func TestGatewayMaySendOnlyThese(t *testing.T) {
	reg := testRegistry(t)
	allowed := map[MessageType]bool{
		TypeAuthChallenge: true, TypeAuthResult: true,
		TypeToolCall: true, TypeJobSubmit: true, TypeJobCancel: true,
	}
	for _, mt := range reg.Types() {
		if reg.AcceptsInbound(mt) != allowed[mt] {
			t.Errorf("%s: accepted from the gateway = %v", mt, reg.AcceptsInbound(mt))
		}
	}
}

func TestValidateBytesRejectsUnknownType(t *testing.T) {
	reg := testRegistry(t)
	raw := []byte(`{"v":2,"type":"not.a.type","id":"m1","node":"n","ts":"2026-10-02T00:00:00Z","payload":{}}`)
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
	raw := []byte(`{"v":2,"type":"heartbeat","id":"m1","node":"n","ts":"2026-10-02T00:00:00Z","payload":{"uptime_s":1},"extra":true}`)
	if err := reg.ValidateBytes(raw); err == nil {
		t.Fatal("an unknown envelope field must be rejected")
	}
}

func TestValidateBytesRejectsWrongEnvelopeVersion(t *testing.T) {
	reg := testRegistry(t)
	raw := []byte(`{"v":1,"type":"heartbeat","id":"m1","node":"n","ts":"2026-10-02T00:00:00Z","payload":{"uptime_s":1}}`)
	err := reg.ValidateBytes(raw)
	if err == nil {
		t.Fatal("envelope v1 must be rejected: its peers have not proven who they are")
	}
}

func TestValidateBytesRejectsBadTimestamp(t *testing.T) {
	reg := testRegistry(t)
	raw := []byte(`{"v":2,"type":"heartbeat","id":"m1","node":"n","ts":"yesterday","payload":{"uptime_s":1}}`)
	if err := reg.ValidateBytes(raw); err == nil {
		t.Fatal("a non-RFC3339 timestamp must be a protocol error, not a parse surprise")
	}
}

func TestValidateBytesRequiresPayloadFields(t *testing.T) {
	reg := testRegistry(t)
	// tool.call without capability/arguments.
	raw := []byte(`{"v":2,"type":"tool.call","id":"m1","node":"n","ts":"2026-10-02T00:00:00Z","payload":{"call_id":"c1"}}`)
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

	env, err := codec.NewMsg(TypeAuthHello, "m-1", AuthHelloPayload{
		PublicKey: NewNonce(), Nonce: NewNonce(), BootID: "b", Name: "test", Version: "0.1.0",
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
	if back.Type != TypeAuthHello || back.ID != "m-1" {
		t.Fatalf("round trip lost fields: %+v", back)
	}
	var p AuthHelloPayload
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
	raw := []byte(`{"v":2,"type":"heartbeat","id":"m1","node":"node-b","ts":"2026-10-02T00:00:00Z","payload":{"uptime_s":1}}`)
	if _, err := codec.Decode(raw); err == nil {
		t.Fatal("a frame addressed to another node must be rejected")
	} else if _, ok := err.(ErrUnknownNode); !ok {
		t.Fatalf("error = %T (%v), want ErrUnknownNode", err, err)
	}
}

func TestCodecRefusesToEmitAnInvalidFrame(t *testing.T) {
	reg := testRegistry(t)
	codec := NewCodec(reg, "node-a")
	_, err := codec.NewMsg(TypeAuthHello, "m-1", AuthHelloPayload{Version: "0.1.0"})
	if err == nil {
		t.Fatal("encode-time validation must reject an out-of-schema payload")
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

func TestCapabilitySchemaRejectsBadRisk(t *testing.T) {
	reg := testRegistry(t)
	doc := map[string]any{
		"name":    "files.read",
		"version": "1.0.0",
		"kind":    "tool",
		"risk":    "probably-fine",
		"input":   map[string]any{"type": "object", "additionalProperties": false},
		"output":  map[string]any{"type": "object"},
	}
	doc["risk"] = "ask"
	if err := reg.ValidateCapability(doc); err != nil {
		t.Fatalf("the valid baseline was refused: %v", err)
	}
	doc["risk"] = "probably-fine"
	if err := reg.ValidateCapability(doc); err == nil {
		t.Fatal("an unknown risk class must be rejected")
	}
}

func TestRegistryVersionMismatchIsFatal(t *testing.T) {
	dir := t.TempDir()
	body := `{"registry_version": 99, "envelope":"e.json", "dispatch":"m.json",
	  "capability":"c.json", "messages":{}}`
	if err := os.WriteFile(filepath.Join(dir, "registry.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRegistry(dir); err == nil {
		t.Fatal("a registry version mismatch must be fatal, not a warning")
	}
}
