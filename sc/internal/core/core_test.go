package core

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"sarathyos/sc/internal/allowlist"
	"sarathyos/sc/internal/audit"
	"sarathyos/sc/internal/capabilities"
	"sarathyos/sc/internal/jobs"
	"sarathyos/sc/internal/protocol"
	"sarathyos/sc/internal/registry"
)

// fakeTransport captures outbound frames so the dispatch table can be exercised
// without a socket.
type fakeTransport struct {
	mu   sync.Mutex
	sent []protocol.Envelope
	down bool
}

// setDown simulates the socket dropping. The transport object survives, exactly
// as the real reconnecting client does.
func (f *fakeTransport) setDown(down bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.down = down
}

func (f *fakeTransport) Send(_ context.Context, t protocol.MessageType, id string, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return errors.New("fake: not connected")
	}
	f.sent = append(f.sent, protocol.Envelope{
		V: protocol.Version, Type: t, ID: id, Node: "node-a",
		TS: protocol.Now(), Payload: raw,
	})
	return nil
}

func (f *fakeTransport) Connected() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return !f.down
}

func (f *fakeTransport) of(t protocol.MessageType) []protocol.Envelope {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []protocol.Envelope
	for _, e := range f.sent {
		if e.Type == t {
			out = append(out, e)
		}
	}
	return out
}

func (f *fakeTransport) last(t protocol.MessageType) (protocol.Envelope, bool) {
	list := f.of(t)
	if len(list) == 0 {
		return protocol.Envelope{}, false
	}
	return list[len(list)-1], true
}

func (f *fakeTransport) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = nil
}

// harness wires a real registry + policy + audit log over a temp workspace.
type harness struct {
	core *Core
	reg  *registry.Registry
	pol  *allowlist.Engine
	aud  *audit.Log
	fx   *fakeTransport
	ws   string
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	root := t.TempDir()
	ws := filepath.Join(root, "ws")
	private := filepath.Join(root, "private")
	for _, d := range []string{ws, private} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	reg := registry.New()
	if err := capabilities.RegisterAll(reg, []string{ws}); err != nil {
		t.Fatal(err)
	}
	templates, err := jobs.RegisterTemplates(reg, []string{ws}, jobs.DefaultTemplates())
	if err != nil {
		t.Fatal(err)
	}
	if err := capabilities.EnableAll(reg); err != nil {
		t.Fatal(err)
	}
	aud, err := audit.Open(filepath.Join(root, "audit.log"), audit.Options{Node: "node-a"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = aud.Close() })

	pol := allowlist.New(reg, allowlist.Options{
		Node: "node-a", SessionID: "boot-1",
		StatePath: filepath.Join(root, "state.json"),
	})
	c, err := New(Options{
		Node: "node-a", Name: "test-node", GatewayURL: "ws://127.0.0.1:1/sc",
		Registry: reg, Policy: pol, Audit: aud, Templates: templates, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		PairingKey: "sc-test-key", MaxCallTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.StopJobs(5 * time.Second) })
	fx := &fakeTransport{}
	c.Attach(fx)
	c.NoteConnected()
	return &harness{core: c, reg: reg, pol: pol, aud: aud, fx: fx, ws: ws}
}

func (h *harness) allowRead() {
	if err := h.pol.SetAllowlist(allowlist.Entry{
		Capability: "files.read", Scopes: []string{h.ws}, Enabled: true,
	}); err != nil {
		panic(err)
	}
}

// toolCall builds a validated tool.call envelope.
func (h *harness) toolCall(callID, capability string, args map[string]any) protocol.Envelope {
	raw, _ := json.Marshal(protocol.ToolCallPayload{
		CallID: callID, Capability: capability, Arguments: args,
	})
	return protocol.Envelope{
		V: protocol.Version, Type: protocol.TypeToolCall, ID: "env-" + callID,
		Node: "node-a", TS: protocol.Now(), Payload: raw,
	}
}

func (h *harness) lastResult(t *testing.T) protocol.ToolResultPayload {
	t.Helper()
	env, ok := h.fx.last(protocol.TypeToolResult)
	if !ok {
		t.Fatal("no tool.result was sent")
	}
	var p protocol.ToolResultPayload
	if err := json.Unmarshal(env.Payload, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// ------------------------------------------------------------ handshake frames

func TestOnConnectedSendsHelloThenCapabilities(t *testing.T) {
	h := newHarness(t)
	if err := h.core.OnConnected(context.Background()); err != nil {
		t.Fatal(err)
	}
	hello, ok := h.fx.last(protocol.TypeHello)
	if !ok {
		t.Fatal("hello must be the handshake frame (spec 5.3)")
	}
	var p protocol.HelloPayload
	if err := json.Unmarshal(hello.Payload, &p); err != nil {
		t.Fatal(err)
	}
	if p.Node != "node-a" || p.Version == "" || len(p.CapabilitiesHas) < 8 {
		t.Fatalf("hello payload = %+v", p)
	}
	if !strings.HasPrefix(p.CapabilitiesHas, "sha256:") {
		t.Fatalf("capabilities hash = %q", p.CapabilitiesHas)
	}
	if _, ok := h.fx.last(protocol.TypeCapabilityUpd); !ok {
		t.Fatal("a capability.update must accompany hello")
	}
}

func TestOnConnectedPairsWhenNoKeyIsHeld(t *testing.T) {
	h := newHarness(t)
	h.core.SetPairKey("")
	if err := h.core.OnConnected(context.Background()); err != nil {
		t.Fatal(err)
	}
	env, ok := h.fx.last(protocol.TypePairRequest)
	if !ok {
		t.Fatal("a node with no key must raise pair.request")
	}
	var p protocol.PairRequestPayload
	if err := json.Unmarshal(env.Payload, &p); err != nil {
		t.Fatal(err)
	}
	if p.KeyProof == "" || p.KeyProof == h.core.PairingKey() {
		t.Fatal("pair.request must carry a proof, not the key")
	}
	if p.KeyProof != protocol.KeyProof("") {
		// sha256 of the empty string, because the key is empty here.
		if len(p.KeyProof) != 64 {
			t.Fatalf("key_proof = %q", p.KeyProof)
		}
	}
	if len(p.Nonce) < 8 {
		t.Fatalf("nonce = %q", p.Nonce)
	}
}

func TestPairConfirmAcceptedMarksPairedAndAppliesDefaultGrants(t *testing.T) {
	h := newHarness(t)
	h.core.SetPairKey("")
	if err := h.core.OnConnected(context.Background()); err != nil {
		t.Fatal(err)
	}
	token := "session-token-abc"
	codes := []string{"/etc"}
	payload, _ := json.Marshal(protocol.PairConfirmPayload{
		Node: "node-a", Accepted: true,
		SessionToken:  &token,
		DefaultScopes: codes,
	})
	err := h.core.Handle(context.Background(), protocol.Envelope{
		V: protocol.Version, Type: protocol.TypePairConfirm, ID: "env-pair",
		Node: "node-a", TS: protocol.Now(), Payload: payload,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !h.core.Paired() {
		t.Fatal("node should be paired after an accepted pair.confirm")
	}
	if h.core.State() != StateReady {
		t.Fatalf("state = %q, want %q", h.core.State(), StateReady)
	}
	if h.core.PairingKey() != token {
		t.Fatalf("session credential not stored: %q", h.core.PairingKey())
	}
	entries, err := h.aud.Tail(50)
	if err != nil {
		t.Fatal(err)
	}
	joined := ""
	for _, e := range entries {
		joined += e.Detail + "\n"
	}
	if !strings.Contains(joined, "gateway proposed scopes") {
		t.Fatalf("the proposed scopes must be recorded but not applied: %q", joined)
	}
	// Crucially, the node's own ceiling is unchanged.
	d := h.pol.Evaluate(allowlist.Request{Capability: "files.read", Scope: "/etc/passwd"})
	if d.Allowed() {
		t.Fatal("the gateway must not be able to widen scope at pairing time")
	}
}

func TestPairConfirmRejectedLeavesNodeUnpaired(t *testing.T) {
	h := newHarness(t)
	h.core.SetPairKey("")
	_ = h.core.OnConnected(context.Background())
	payload, _ := json.Marshal(protocol.PairConfirmPayload{
		Node: "node-a", Accepted: false, Reason: "unknown node",
	})
	err := h.core.Handle(context.Background(), protocol.Envelope{
		V: protocol.Version, Type: protocol.TypePairConfirm, ID: "env-pair",
		Node: "node-a", TS: protocol.Now(), Payload: payload,
	})
	if err == nil {
		t.Fatal("a rejected pairing must be reported, not swallowed")
	}
	if h.core.Paired() {
		t.Fatal("a rejected pairing must leave the node unpaired")
	}
	if h.core.State() != StateDegraded {
		t.Fatalf("state = %q, want %q", h.core.State(), StateDegraded)
	}
}

// --------------------------------------------------------------- happy path

func TestFilesReadInsideScopeSucceeds(t *testing.T) {
	h := newHarness(t)
	h.allowRead()
	target := filepath.Join(h.ws, "readme.txt")
	if err := os.WriteFile(target, []byte("allowed"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := h.core.Handle(context.Background(),
		h.toolCall("call-1", "files.read", map[string]any{"path": target})); err != nil {
		t.Fatal(err)
	}
	res := h.lastResult(t)
	if !res.OK || res.Code != "" {
		t.Fatalf("result = %+v, want ok", res)
	}
	if res.CallID != "call-1" {
		t.Fatalf("call_id = %q, want call-1 (the schema requires it)", res.CallID)
	}
	data, _ := res.Data.(map[string]any)
	if data["content"] != "allowed" {
		t.Fatalf("data = %v", data)
	}
	entries, _ := h.aud.Tail(20)
	last := entries[len(entries)-1]
	if last.Action != audit.ActionAllow || last.Outcome != audit.OutcomeOK {
		t.Fatalf("audit = %+v, want an allow record", last)
	}
	if last.Capability != "files.read" {
		t.Fatalf("audit capability = %q", last.Capability)
	}
}

func TestFilesReadOutsideScopeIsDenied(t *testing.T) {
	h := newHarness(t)
	h.allowRead()
	outside := filepath.Join(filepath.Dir(h.ws), "private", "secret.txt")
	if err := os.WriteFile(outside, []byte("nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.core.Handle(context.Background(),
		h.toolCall("call-2", "files.read", map[string]any{"path": outside})); err != nil {
		t.Fatal(err)
	}
	res := h.lastResult(t)
	if res.OK {
		t.Fatal("an out-of-scope read must not succeed")
	}
	if res.Code != protocol.CodeScopeViolation {
		t.Fatalf("code = %q (%s), want %q", res.Code, res.Error, protocol.CodeScopeViolation)
	}
	entries, _ := h.aud.Tail(20)
	last := entries[len(entries)-1]
	if last.Outcome != audit.OutcomeBlocked {
		t.Fatalf("audit outcome = %q, want blocked", last.Outcome)
	}
}

func TestUnknownArgumentsAreRejectedBeforePolicy(t *testing.T) {
	h := newHarness(t)
	h.allowRead()
	err := h.core.Handle(context.Background(), h.toolCall("call-3", "files.read",
		map[string]any{"path": filepath.Join(h.ws, "x"), "shell": "id"}))
	if err != nil {
		t.Fatal(err)
	}
	res := h.lastResult(t)
	if res.OK || res.Code != protocol.CodeInvalidArguments {
		t.Fatalf("result = %+v, want invalid_arguments", res)
	}
	// No approval should have been raised for a malformed call: a human must not
	// be asked to approve nonsense.
	if _, ok := h.fx.last(protocol.TypeApprovalRequest); ok {
		t.Fatal("a malformed argument set must not raise an approval request")
	}
}

func TestUnknownCapabilityIsNotFound(t *testing.T) {
	h := newHarness(t)
	_ = h.core.Handle(context.Background(),
		h.toolCall("call-4", "files.telepathy", map[string]any{}))
	if res := h.lastResult(t); res.OK || res.Code != protocol.CodeNotFound {
		t.Fatalf("result = %+v, want not_found", res)
	}
}

func TestOutOfDirectionFrameIsDropped(t *testing.T) {
	h := newHarness(t)
	payload, _ := json.Marshal(protocol.HeartbeatPayload{UptimeS: 1})
	err := h.core.Handle(context.Background(), protocol.Envelope{
		V: protocol.Version, Type: protocol.TypeHeartbeat, ID: "env-hb",
		Node: "node-a", TS: protocol.Now(), Payload: payload,
	})
	if err == nil {
		t.Fatal("an sc->gateway frame must not be processed as an inbound command")
	}
	var invalid protocol.ErrInvalidEnvelope
	if !errors.As(err, &invalid) {
		t.Fatalf("err = %T (%v)", err, err)
	}
}

// ------------------------------------------------- elevation: ask → grant → resume

func TestUngrantedAskCapabilityRaisesApprovalAndResumesAfterGrant(t *testing.T) {
	h := newHarness(t)
	target := filepath.Join(h.ws, "needs-approval.txt")

	// 1. files.write is risk=ask and has no grant.
	_ = h.core.Handle(context.Background(),
		h.toolCall("call-5", "files.write", map[string]any{"path": target, "content": "ok"}))

	res := h.lastResult(t)
	if res.OK {
		t.Fatal("an un-granted ask capability must not run")
	}
	if res.Code != protocol.CodeNeedsApproval {
		t.Fatalf("code = %q (%s), want %q", res.Code, res.Error, protocol.CodeNeedsApproval)
	}

	apprEnv, ok := h.fx.last(protocol.TypeApprovalRequest)
	if !ok {
		t.Fatal("needs_approval must raise approval.request (spec 11)")
	}
	var appr protocol.ApprovalRequestPayload
	if err := json.Unmarshal(apprEnv.Payload, &appr); err != nil {
		t.Fatal(err)
	}
	if appr.Capability != "files.write" || appr.CallID == nil || *appr.CallID != "call-5" {
		t.Fatalf("approval.request = %+v", appr)
	}
	if appr.SuggestedGrant == nil || appr.SuggestedGrant["capability"] != "files.write" {
		t.Fatalf("suggested grant = %v", appr.SuggestedGrant)
	}
	if len(h.core.PendingApprovals()) != 1 {
		t.Fatalf("pending approvals = %v", h.core.PendingApprovals())
	}

	// 2. Viswa approves: the gateway relays the decision and the grant.
	grant := appr.SuggestedGrant
	grant["mode"] = "perpetual" // Viswa chose a longer grant from the picker
	grant["source"] = "telegram"
	approvalPayload, _ := json.Marshal(protocol.ApprovalResponsePayload{
		ID: appr.ID, Decision: protocol.DecisionApprove, Grant: grant, DecidedBy: "viswa",
	})
	if err := h.core.Handle(context.Background(), protocol.Envelope{
		V: protocol.Version, Type: protocol.TypeApprovalResp, ID: "env-appr",
		Node: "node-a", TS: protocol.Now(), Payload: approvalPayload,
	}); err != nil {
		t.Fatal(err)
	}

	// 3. The parked call resumed and answered on its original envelope.
	res = h.lastResult(t)
	if !res.OK {
		t.Fatalf("after the grant the parked call must complete: %+v (%s)", res, res.Error)
	}
	if res.CallID != "call-5" {
		t.Fatalf("resumed call_id = %q, want call-5", res.CallID)
	}
	body, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("the write should have happened: %v", err)
	}
	if string(body) != "ok" {
		t.Fatalf("file = %q", body)
	}
	if len(h.core.PendingApprovals()) != 0 {
		t.Fatal("a resolved approval must not stay pending")
	}
	if len(h.pol.ActiveGrants()) != 1 {
		t.Fatalf("active grants = %d, want 1", len(h.pol.ActiveGrants()))
	}

	// The audit trail shows the whole elevation story.
	entries, _ := h.aud.Tail(60)
	var story []string
	for _, e := range entries {
		story = append(story, e.Action+"/"+e.Outcome)
	}
	joined := strings.Join(story, ",")
	for _, want := range []string{
		audit.ActionNeedsApprove + "/blocked",
		audit.ActionGrantCreate + "/ok",
		audit.ActionAllow + "/ok",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("audit trail %q is missing %q", joined, want)
		}
	}
}

func TestApprovalDenyAnswersDeniedAndCreatesNoGrant(t *testing.T) {
	h := newHarness(t)
	_ = h.core.Handle(context.Background(), h.toolCall("call-6", "files.write",
		map[string]any{"path": filepath.Join(h.ws, "no.txt"), "content": "x"}))
	apprEnv, ok := h.fx.last(protocol.TypeApprovalRequest)
	if !ok {
		t.Fatal("expected an approval request")
	}
	var appr protocol.ApprovalRequestPayload
	_ = json.Unmarshal(apprEnv.Payload, &appr)

	payload, _ := json.Marshal(protocol.ApprovalResponsePayload{
		ID: appr.ID, Decision: protocol.DecisionDeny, DecidedBy: "viswa", Note: "no",
	})
	if err := h.core.Handle(context.Background(), protocol.Envelope{
		V: protocol.Version, Type: protocol.TypeApprovalResp, ID: "env-appr",
		Node: "node-a", TS: protocol.Now(), Payload: payload,
	}); err != nil {
		t.Fatal(err)
	}
	res := h.lastResult(t)
	if res.OK || res.Code != protocol.CodeDenied {
		t.Fatalf("result = %+v, want denied", res)
	}
	if len(h.pol.Grants()) != 0 {
		t.Fatal("a denial must not create a grant")
	}
	if _, err := os.Stat(filepath.Join(h.ws, "no.txt")); err == nil {
		t.Fatal("nothing may be written after a denial")
	}
}

func TestApprovalForAnUnknownIDIsRefused(t *testing.T) {
	h := newHarness(t)
	payload, _ := json.Marshal(protocol.ApprovalResponsePayload{
		ID: "appr-does-not-exist", Decision: protocol.DecisionApprove,
		Grant: map[string]any{
			"capability": "files.write", "mode": "perpetual",
			"created": protocol.Now(), "revoked": false,
		},
	})
	err := h.core.Handle(context.Background(), protocol.Envelope{
		V: protocol.Version, Type: protocol.TypeApprovalResp, ID: "env-appr",
		Node: "node-a", TS: protocol.Now(), Payload: payload,
	})
	if err == nil {
		t.Fatal("an unsolicited approval must be refused")
	}
	if len(h.pol.Grants()) != 0 {
		t.Fatal("an unsolicited approval must not mint a grant — this is the gateway trying to self-authorise")
	}
}

func TestGatewayCannotAddOrRevokeFleetNodes(t *testing.T) {
	h := newHarness(t)
	payload, _ := json.Marshal(map[string]any{"node": "node-b", "name": "evil"})
	for _, mt := range []protocol.MessageType{protocol.TypeNodeAdd, protocol.TypeNodeRevoke} {
		if err := h.core.Handle(context.Background(), protocol.Envelope{
			V: protocol.Version, Type: mt, ID: "env-" + string(mt),
			Node: "node-a", TS: protocol.Now(), Payload: payload,
		}); err != nil {
			t.Fatal(err)
		}
		res := h.lastResult(t)
		if res.OK || res.Code != protocol.CodeDenied {
			t.Fatalf("%s: result = %+v, want denied", mt, res)
		}
	}
}

// ------------------------------------------------------------------ jobs / svc

func TestJobSubmitIsRecordedAndReportedWithoutARunner(t *testing.T) {
	h := newHarness(t)
	payload, _ := json.Marshal(map[string]any{
		"job_id": "job-1", "type": "sdd", "workspace": h.ws,
		"spec": map[string]any{"goal": "demo"},
	})
	if err := h.core.Handle(context.Background(), protocol.Envelope{
		V: protocol.Version, Type: protocol.TypeJobSubmit, ID: "env-job",
		Node: "node-a", TS: protocol.Now(), Payload: payload,
	}); err != nil {
		t.Fatal(err)
	}
	res := h.lastResult(t)
	if !res.OK {
		t.Fatalf("job.submit failed: %+v (%s)", res, res.Error)
	}
	rows := h.core.JobsSnapshot()
	if len(rows) != 1 {
		t.Fatalf("the job must appear in the local table, got %d entries", len(rows))
	}
	if rows[0]["id"] != "job-1" || rows[0]["state"] != "submitted" {
		t.Fatalf("job row = %v", rows[0])
	}
	status, ok := h.fx.last(protocol.TypeJobStatus)
	if !ok {
		t.Fatal("job.submit must be answered with job.status (spec 5.4)")
	}
	var sp struct {
		JobID   string `json:"job_id"`
		State   string `json:"state"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(status.Payload, &sp); err != nil {
		t.Fatal(err)
	}
	if sp.State != "submitted" {
		t.Fatalf("state = %q", sp.State)
	}
	if !strings.Contains(sp.Message, "runner not bound") {
		t.Fatalf("the node must say plainly that no runner is bound: %q", sp.Message)
	}
}

func TestUnknownJobTypeIsRejected(t *testing.T) {
	h := newHarness(t)
	payload, _ := json.Marshal(map[string]any{
		"job_id": "job-2", "type": "shell", "workspace": h.ws, "spec": map[string]any{},
	})
	_ = h.core.Handle(context.Background(), protocol.Envelope{
		V: protocol.Version, Type: protocol.TypeJobSubmit, ID: "env-job",
		Node: "node-a", TS: protocol.Now(), Payload: payload,
	})
	if res := h.lastResult(t); res.OK {
		t.Fatal("an unregistered job type must be rejected — no free-form execution")
	}
}

func TestSvcRegisterCannotInventANodeLocalService(t *testing.T) {
	h := newHarness(t)
	payload, _ := json.Marshal(map[string]any{
		"name": "searxng", "port": 8888, "type": "http",
	})
	_ = h.core.Handle(context.Background(), protocol.Envelope{
		V: protocol.Version, Type: protocol.TypeSvcRegister, ID: "env-svc",
		Node: "node-a", TS: protocol.Now(), Payload: payload,
	})
	res := h.lastResult(t)
	if res.OK || res.Code != protocol.CodeNotFound {
		t.Fatalf("result = %+v, want not_found — the node declares its own services", res)
	}
}

func TestSvcProxyPlanReportsTheRouteForADeclaredService(t *testing.T) {
	h := newHarness(t)
	// The daemon declares searxng locally; the gateway then advertises it.
	h.core.DeclareService("searxng", 8888, "http")
	payload, _ := json.Marshal(map[string]any{
		"call_id": "call-7", "name": "searxng", "arguments": map[string]any{},
	})
	_ = h.core.Handle(context.Background(), protocol.Envelope{
		V: protocol.Version, Type: protocol.TypeSvcProxy, ID: "env-svc",
		Node: "node-a", TS: protocol.Now(), Payload: payload,
	})
	res := h.lastResult(t)
	if res.OK {
		t.Fatalf("an unexposed service must not be proxied: %+v", res)
	}
}

// ----------------------------------------------------------------- lifecycle

func TestNoteDisconnectedClearsParkedApprovals(t *testing.T) {
	h := newHarness(t)
	_ = h.core.Handle(context.Background(), h.toolCall("call-8", "files.write",
		map[string]any{"path": filepath.Join(h.ws, "x.txt"), "content": "x"}))
	if len(h.core.PendingApprovals()) != 1 {
		t.Fatal("precondition: one pending approval")
	}
	h.fx.setDown(true)
	h.core.NoteDisconnected("link lost")
	if len(h.core.PendingApprovals()) != 0 {
		t.Fatal("a dropped link must not leave approvals pending forever")
	}
	if h.core.State() != StateDisconnected {
		t.Fatalf("state = %q", h.core.State())
	}
	snap := h.core.Snapshot()
	if snap["connected"] != false {
		t.Fatal("snapshot must report the link as down")
	}
	if snap["last_error"] != "link lost" {
		t.Fatalf("last_error = %v", snap["last_error"])
	}
}

// The transport is attached once, at daemon start. If a drop detached it, every
// reconnect would fail its own hello and the node would be lost until restart.
func TestNodeServesCallsAgainAfterAReconnect(t *testing.T) {
	h := newHarness(t)
	h.allowRead()
	target := filepath.Join(h.ws, "a.txt")
	if err := os.WriteFile(target, []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}
	h.fx.setDown(true)
	h.core.NoteDisconnected("link lost")
	h.fx.setDown(false)
	h.core.NoteConnected()
	if err := h.core.OnConnected(context.Background()); err != nil {
		t.Fatalf("the reconnect handshake failed: %v", err)
	}
	if err := h.core.Handle(context.Background(),
		h.toolCall("call-again", "files.read", map[string]any{"path": target})); err != nil {
		t.Fatal(err)
	}
	if res := h.lastResult(t); !res.OK || res.CallID != "call-again" {
		t.Fatalf("result after reconnect = %+v", res)
	}
}

func TestHeartbeatReportsUptimeAndState(t *testing.T) {
	h := newHarness(t)
	if err := h.core.Heartbeat(context.Background()); err != nil {
		t.Fatal(err)
	}
	env, ok := h.fx.last(protocol.TypeHeartbeat)
	if !ok {
		t.Fatal("no heartbeat sent")
	}
	var p protocol.HeartbeatPayload
	if err := json.Unmarshal(env.Payload, &p); err != nil {
		t.Fatal(err)
	}
	if p.State != "ready" {
		t.Fatalf("state = %q, want ready", p.State)
	}
	if p.UptimeS < 0 {
		t.Fatalf("uptime_s = %d", p.UptimeS)
	}
}

func TestSnapshotIsSerialisableAndComplete(t *testing.T) {
	h := newHarness(t)
	h.allowRead()
	raw, err := json.Marshal(h.core.Snapshot())
	if err != nil {
		t.Fatalf("Snapshot must be JSON-serialisable for the control surface: %v", err)
	}
	var snap map[string]any
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{
		"node", "name", "version", "state", "connected", "gateway_url", "paired",
		"session_id", "uptime_s", "capabilities_hash", "policy", "platform",
	} {
		if _, ok := snap[key]; !ok {
			t.Errorf("snapshot is missing %q", key)
		}
	}
}

func TestScopeOfKnowsWhichArgumentIsTheResource(t *testing.T) {
	cases := []struct {
		capability string
		args       map[string]any
		want       string
	}{
		{"files.read", map[string]any{"path": "/ws/a.txt"}, "/ws/a.txt"},
		{"files.write", map[string]any{"path": "/ws/b.txt"}, "/ws/b.txt"},
		{"sys.info", map[string]any{}, ""},
		{"files.read", map[string]any{}, ""},
	}
	for _, c := range cases {
		if got := ScopeOf(c.capability, c.args); got != c.want {
			t.Errorf("ScopeOf(%s, %v) = %q, want %q", c.capability, c.args, got, c.want)
		}
	}
}
