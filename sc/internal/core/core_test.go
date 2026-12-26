package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

// fakeTransport records outbound frames. It encodes through the real codec, so a
// frame the schemas would refuse fails the test that produced it.
type fakeTransport struct {
	t     *testing.T
	codec *protocol.Codec
	mu    sync.Mutex
	sent  []protocol.Envelope
	down  bool
}

func (f *fakeTransport) setDown(down bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.down = down
}

func (f *fakeTransport) Send(_ context.Context, mt protocol.MessageType, id string, payload any) error {
	env, err := f.codec.NewMsg(mt, id, payload)
	if err != nil {
		f.t.Errorf("the node tried to send an invalid %s: %v", mt, err)
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return errors.New("fake: not connected")
	}
	f.sent = append(f.sent, env)
	return nil
}

func (f *fakeTransport) Connected() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return !f.down
}

func all[T any](f *fakeTransport, mt protocol.MessageType) []T {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []T
	for _, e := range f.sent {
		if e.Type == mt {
			var p T
			_ = json.Unmarshal(e.Payload, &p)
			out = append(out, p)
		}
	}
	return out
}

type harness struct {
	t    *testing.T
	core *Core
	pol  *allowlist.Engine
	aud  *audit.Log
	fx   *fakeTransport
	ws   string
}

func script(name, risk string, body string) jobs.Template {
	return jobs.Template{
		Name: name, Title: name, Description: name, Risk: risk, Timeout: time.Minute, NeedsWorkspace: true,
		Argv:   []jobs.Arg{{Literal: "/bin/sh"}, {Literal: "-c"}, {Literal: body}, {Literal: "sh"}, {Format: "{word}"}},
		Schema: map[string]any{"properties": map[string]any{"word": map[string]any{"type": "string", "enum": []any{"a", "b"}}}},
	}
}

func newHarness(t *testing.T, edit ...func(*Options)) *harness {
	t.Helper()
	root := t.TempDir()
	ws := filepath.Join(root, "ws")
	other := filepath.Join(root, "other")
	for _, d := range []string{ws, other} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	reg := registry.New()
	if err := capabilities.RegisterAll(reg, []string{ws, other}); err != nil {
		t.Fatal(err)
	}
	templates, errs := jobs.RegisterTemplates(reg, []string{ws, other}, []jobs.Template{
		script("t.auto", registry.RiskAuto, `echo "$1 in $(basename "$PWD")"`),
		script("t.fail", registry.RiskAuto, "echo broken >&2; exit 7"),
		script("t.slow", registry.RiskAuto, "sleep 60"),
		script("t.ask", registry.RiskAsk, "touch ran"),
	}, map[string]jobs.Found{"/bin/sh": {Name: "sh"}})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	aud, err := audit.Open(filepath.Join(root, "audit.log"), audit.Options{Node: "node-a"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = aud.Close() })
	pol := allowlist.New(reg, allowlist.Options{Node: "node-a", StatePath: filepath.Join(root, "state.json")})
	opts := Options{
		Node: "node-a", Registry: reg, Policy: pol, Audit: aud, Templates: templates, Paired: true,
		Workspaces: map[string]string{"app": ws, "other": other}, NeutralDir: root,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	for _, e := range edit {
		e(&opts)
	}
	c, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.StopJobs(5 * time.Second) })
	protoReg, err := protocol.DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	fx := &fakeTransport{t: t, codec: protocol.NewCodec(protoReg, "node-a")}
	c.Attach(fx, "ws://127.0.0.1:1/sc")
	return &harness{t: t, core: c, pol: pol, aud: aud, fx: fx, ws: ws}
}

func (h *harness) on(tools ...string) {
	h.t.Helper()
	for _, tool := range tools {
		if err := h.pol.SetAllowlist(allowlist.Entry{Capability: tool, Scopes: []string{h.ws}, Enabled: true}); err != nil {
			h.t.Fatal(err)
		}
	}
}

func (h *harness) handle(mt protocol.MessageType, payload any) error {
	h.t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		h.t.Fatal(err)
	}
	return h.core.Handle(context.Background(), protocol.Envelope{
		V: protocol.Version, Type: mt, ID: "x", Node: "node-a", TS: protocol.Now(), Payload: raw})
}

func (h *harness) call(id, tool, ws string, args map[string]any) {
	h.t.Helper()
	if err := h.handle(protocol.TypeToolCall, toolRequest{CallID: id, Capability: tool, Workspace: ws, Arguments: args}); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) submit(id, tool, ws string, args map[string]any) {
	h.t.Helper()
	if args == nil {
		args = map[string]any{"word": "a"}
	}
	if err := h.handle(protocol.TypeJobSubmit, jobRequest{JobID: id, Capability: tool, Workspace: ws, Arguments: args}); err != nil {
		h.t.Fatal(err)
	}
}

// codes lists the result codes sent for a call, in order.
func (h *harness) codes(id string) string {
	var out []string
	for _, r := range all[protocol.ToolResultPayload](h.fx, protocol.TypeToolResult) {
		if r.CallID == id {
			code := r.Code
			if r.OK {
				code = "ok"
			}
			out = append(out, code)
		}
	}
	return strings.Join(out, " ")
}

// states lists the states sent for a job, in order.
func (h *harness) states(id string) string {
	var out []string
	for _, s := range all[protocol.JobStatusPayload](h.fx, protocol.TypeJobStatus) {
		if s.JobID == id {
			out = append(out, s.State)
		}
	}
	return strings.Join(out, " ")
}

func (h *harness) last(id string) protocol.JobStatusPayload {
	var last protocol.JobStatusPayload
	for _, s := range all[protocol.JobStatusPayload](h.fx, protocol.TypeJobStatus) {
		if s.JobID == id {
			last = s
		}
	}
	return last
}

func (h *harness) waitFor(what string, cond func() bool) {
	h.t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if cond() {
			return
		}
	}
	h.t.Fatalf("timed out waiting for %s", what)
}

func (h *harness) ended(id string) {
	h.t.Helper()
	h.waitFor(id+" to end", func() bool { return jobs.Terminal(h.last(id).State) })
}

func (h *harness) pendingID() string {
	h.t.Helper()
	p := h.core.PendingApprovals()
	if len(p) != 1 {
		h.t.Fatalf("%d requests waiting, want 1", len(p))
	}
	return p[0]["id"].(string)
}

func (h *harness) audited(action, outcome, subject string) bool {
	entries, err := h.aud.Tail(500)
	if err != nil {
		h.t.Fatal(err)
	}
	for _, e := range entries {
		if e.Action == action && e.Outcome == outcome && (e.CallID == subject || e.JobID == subject) {
			return true
		}
	}
	return false
}

func TestOfferHoldsOnlyWhatTheOwnerTurnedOn(t *testing.T) {
	h := newHarness(t)
	if n := len(h.core.Offer()); n != 0 {
		t.Fatalf("a new node offers %d tools", n)
	}
	h.on("files.read", "t.ask")
	if err := h.core.OnConnected(context.Background()); err != nil {
		t.Fatal(err)
	}
	sent := all[protocol.CapabilityUpdatePayload](h.fx, protocol.TypeCapabilityUpd)
	if len(sent) != 1 || len(sent[0].Capabilities) != 2 {
		t.Fatalf("sent %+v", sent)
	}
	before := sent[0].Hash
	h.on("files.write")
	if err := h.core.Announce(context.Background()); err != nil {
		t.Fatal(err)
	}
	sent = all[protocol.CapabilityUpdatePayload](h.fx, protocol.TypeCapabilityUpd)
	if sent[1].Hash == before || len(sent[1].Capabilities) != 3 {
		t.Errorf("the gateway cannot notice the change: %+v", sent[1])
	}
	if raw, _ := json.Marshal(sent); strings.Contains(string(raw), h.ws) {
		t.Error("the offer reveals a local path")
	}
}

func TestEveryRefusalIsAnsweredWithItsReasonAndAudited(t *testing.T) {
	h := newHarness(t)
	h.on("files.read", "files.write", "t.auto")
	good := map[string]any{"path": "a.txt"}
	for id, tc := range map[string]struct {
		tool, ws string
		args     map[string]any
		code     string
	}{
		"unknown tool":     {"shell.exec", "app", nil, protocol.CodeNotFound},
		"turned off":       {"sys.info", "", nil, protocol.CodeDisabled},
		"unknown argument": {"files.read", "app", map[string]any{"path": "a", "x": 1}, protocol.CodeInvalidArguments},
		"no workspace":     {"files.read", "", good, protocol.CodeInvalidArguments},
		"bad workspace":    {"files.read", "nope", good, protocol.CodeNotFound},
		"off there":        {"files.read", "other", good, protocol.CodeScopeViolation},
		"a real path":      {"files.read", h.ws, good, protocol.CodeNotFound},
		"climbs out":       {"files.read", "app", map[string]any{"path": "../other/a"}, protocol.CodeScopeViolation},
		// Refused outright: a person must not be asked about something no answer allows.
		"ask, climbs out": {"files.write", "app", map[string]any{"path": "../x", "content": ""}, protocol.CodeScopeViolation},
		"job as a call":   {"t.auto", "app", map[string]any{"word": "a"}, protocol.CodeInvalidArguments},
		"missing file":    {"files.read", "app", good, protocol.CodeNotFound},
	} {
		h.call(id, tc.tool, tc.ws, tc.args)
		if got := h.codes(id); got != tc.code {
			t.Errorf("%s: answered %q, want %q", id, got, tc.code)
		}
		if !h.audited(audit.ActionDeny, audit.OutcomeBlocked, id) && !h.audited(audit.ActionCapability, audit.OutcomeBlocked, id) {
			t.Errorf("%s: the refusal is not in the audit log", id)
		}
	}
	for _, r := range all[protocol.ToolResultPayload](h.fx, protocol.TypeToolResult) {
		if r.CallID != "a real path" && strings.Contains(r.Error, h.ws) {
			t.Errorf("%s: the error reveals a local path: %s", r.CallID, r.Error)
		}
	}
	if len(h.core.PendingApprovals()) != 0 {
		t.Error("a refusal raised an approval request")
	}
}

func TestApprovedCallRunsOnceAndLaterCallsAskAgain(t *testing.T) {
	h := newHarness(t)
	h.on("files.write")
	args := map[string]any{"path": "a.txt", "content": "hi"}
	h.call("c1", "files.write", "app", args)
	id := h.pendingID()
	if err := h.core.Decide(id, Decision{Approve: true}); err != nil {
		t.Fatal(err)
	}
	if got := h.codes("c1"); got != "needs_approval ok" {
		t.Errorf("answers = %q; the final one must follow the interim one", got)
	}
	if err := h.core.Decide(id, Decision{Approve: true}); err == nil {
		t.Error("the same request was approved twice")
	}
	h.call("c2", "files.write", "app", args)
	if got := h.codes("c2"); got != "needs_approval" {
		t.Errorf("approving once let a second call through: %q", got)
	}
	updates := all[protocol.ApprovalUpdatePayload](h.fx, protocol.TypeApprovalUpdate)
	if len(updates) != 1 || updates[0].ID != id || updates[0].Outcome != protocol.OutcomeApproved {
		t.Errorf("updates = %+v", updates)
	}
}

func TestApprovalIsCheckedAgainWhenItIsGiven(t *testing.T) {
	h := newHarness(t)
	h.on("files.write", "t.ask")
	h.call("c1", "files.write", "app", map[string]any{"path": "d/a.txt", "content": "x"})
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(h.ws, "d")); err != nil {
		t.Fatal(err)
	}
	if err := h.core.Decide(h.pendingID(), Decision{Approve: true}); err != nil {
		t.Fatal(err)
	}
	if got := h.codes("c1"); got != "needs_approval scope_violation" {
		t.Errorf("a folder swapped for a link while waiting: %q", got)
	}
	h.submit("j1", "t.ask", "app", nil)
	if err := h.pol.RemoveAllowlist("t.ask"); err != nil {
		t.Fatal(err)
	}
	if err := h.core.Decide(h.pendingID(), Decision{Approve: true}); err != nil {
		t.Fatal(err)
	}
	if s := h.last("j1"); s.State != jobs.StateFailed || s.Code != protocol.CodeDisabled {
		t.Errorf("a tool turned off while waiting: %+v", s)
	}
}

func TestLastingApprovalCoversOnlyThatToolAndWorkspace(t *testing.T) {
	h := newHarness(t)
	for _, tool := range []string{"files.write", "t.ask"} {
		if err := h.pol.SetAllowlist(allowlist.Entry{Capability: tool, Enabled: true,
			Scopes: []string{h.core.opts.Workspaces["app"], h.core.opts.Workspaces["other"]}}); err != nil {
			t.Fatal(err)
		}
	}
	args := map[string]any{"path": "a.txt", "content": "x"}
	h.call("c1", "files.write", "app", args)
	if err := h.core.Decide(h.pendingID(), Decision{Approve: true, Always: true, Source: allowlist.SourceUI}); err != nil {
		t.Fatal(err)
	}
	h.call("c2", "files.write", "app", args)
	h.call("c3", "files.write", "other", args)
	h.submit("j1", "t.ask", "app", nil)
	if a, b, c := h.codes("c2"), h.codes("c3"), h.last("j1").State; a != "ok" || b != "needs_approval" || c != jobs.StateInputRequired {
		t.Errorf("same place %q, other workspace %q, other tool %q", a, b, c)
	}
}

func TestDeniedAndIgnoredRequestsNeverRun(t *testing.T) {
	h := newHarness(t, func(o *Options) { o.ApprovalTTL = 150 * time.Millisecond })
	h.on("t.ask")
	h.submit("denied", "t.ask", "app", nil)
	if err := h.core.Decide(h.pendingID(), Decision{}); err != nil {
		t.Fatal(err)
	}
	h.submit("ignored", "t.ask", "app", nil)
	id := h.pendingID()
	h.ended("ignored")
	if d, i := h.last("denied").Code, h.last("ignored").Code; d != protocol.CodeDenied || i != protocol.CodeExpired {
		t.Errorf("codes = %q, %q", d, i)
	}
	if err := h.core.Decide(id, Decision{Approve: true}); err == nil {
		t.Error("an expired request could still be approved")
	}
	if _, err := os.Stat(filepath.Join(h.ws, "ran")); err == nil {
		t.Error("the command ran")
	}
	if !h.audited(audit.ActionDeny, audit.OutcomeBlocked, "denied") {
		t.Error("the denial is not recorded as one")
	}
}

func TestApprovalQueueIsBounded(t *testing.T) {
	h := newHarness(t)
	h.on("files.write")
	for i := 0; i <= maxPending; i++ {
		h.call(fmt.Sprint("c", i), "files.write", "app", map[string]any{"path": "a", "content": ""})
	}
	if n := len(h.core.PendingApprovals()); n != maxPending {
		t.Errorf("%d waiting, want %d", n, maxPending)
	}
	if got := h.codes(fmt.Sprint("c", maxPending)); got != "needs_approval busy" {
		t.Errorf("the one over the limit got %q", got)
	}
}

func TestGatewayHasNoMessageThatChangesPolicy(t *testing.T) {
	h := newHarness(t)
	h.on("files.write")
	h.call("c1", "files.write", "app", map[string]any{"path": "a", "content": ""})
	id := h.pendingID()
	for _, mt := range []protocol.MessageType{
		"approval.response", protocol.TypeApprovalUpdate, protocol.TypeApprovalRequest, protocol.TypeCapabilityUpd, "pair.confirm",
	} {
		if err := h.handle(mt, map[string]any{"id": id, "outcome": "approved", "decision": "approve"}); err == nil {
			t.Errorf("%s was accepted from the gateway", mt)
		}
	}
	if h.pendingID() != id || len(h.pol.Grants()) != 0 {
		t.Error("a gateway message answered an approval")
	}
}

func TestJobReportsItsRealOutcome(t *testing.T) {
	h := newHarness(t)
	h.on("t.auto", "t.fail")
	h.submit("ok", "t.auto", "app", nil)
	h.submit("bad", "t.fail", "app", nil)
	h.ended("ok")
	h.ended("bad")
	if got := h.states("ok"); got != "submitted running completed" {
		t.Errorf("states = %s", got)
	}
	if out := h.last("ok").Output; out["exit_code"] != float64(0) || out["log_tail"] != "a in ws\n" || out["truncated"] != false {
		t.Errorf("output = %v", out)
	}
	if s := h.last("bad"); s.State != jobs.StateFailed || s.Output["exit_code"] != float64(7) || s.Output["log_tail"] != "broken\n" {
		t.Errorf("status = %+v", s)
	}
	events := all[protocol.JobEventPayload](h.fx, protocol.TypeJobEvents)
	if len(events) < 2 {
		t.Errorf("no live output: %+v", events)
	}
}

func TestInvalidJobsFailWithoutAskingAnyone(t *testing.T) {
	h := newHarness(t)
	h.on("t.ask", "files.read")
	for id, tc := range map[string]struct {
		tool, ws string
		args     map[string]any
		code     string
	}{
		"unknown":   {"no.such", "app", nil, protocol.CodeNotFound},
		"bad value": {"t.ask", "app", map[string]any{"word": "zzz"}, protocol.CodeInvalidArguments},
		"off":       {"t.auto", "app", nil, protocol.CodeDisabled},
		"off there": {"t.ask", "other", nil, protocol.CodeScopeViolation},
		"no place":  {"t.ask", "", nil, protocol.CodeInvalidArguments},
		"a call":    {"files.read", "app", map[string]any{"path": "a"}, protocol.CodeInvalidArguments},
	} {
		h.submit(id, tc.tool, tc.ws, tc.args)
		if s := h.last(id); s.State != jobs.StateFailed || s.Code != tc.code {
			t.Errorf("%s: %+v, want %s", id, s, tc.code)
		}
	}
	if len(h.core.PendingApprovals()) != 0 {
		t.Error("an invalid job raised an approval request")
	}
}

func TestRepeatedJobIDNeverRunsTwice(t *testing.T) {
	h := newHarness(t)
	h.on("t.ask")
	h.submit("j", "t.ask", "app", nil)
	h.submit("j", "t.ask", "app", nil)
	if err := h.core.Decide(h.pendingID(), Decision{Approve: true}); err != nil {
		t.Fatal(err)
	}
	h.ended("j")
	if err := os.Remove(filepath.Join(h.ws, "ran")); err != nil {
		t.Fatal(err)
	}
	h.submit("j", "t.ask", "app", nil)
	if got := h.states("j"); !strings.HasSuffix(got, "completed completed") {
		t.Errorf("states = %s", got)
	}
	if len(h.core.PendingApprovals()) != 0 {
		t.Error("the repeated job asked again")
	}
	if _, err := os.Stat(filepath.Join(h.ws, "ran")); err == nil {
		t.Error("the repeated job ran again")
	}
}

func TestRunningJobsAreBounded(t *testing.T) {
	h := newHarness(t)
	h.on("t.slow")
	for i := 0; i <= maxRunning; i++ {
		h.submit(fmt.Sprint("s", i), "t.slow", "app", nil)
	}
	if s := h.last(fmt.Sprint("s", maxRunning)); s.State != jobs.StateFailed || s.Code != protocol.CodeBusy {
		t.Errorf("the job over the limit: %+v", s)
	}
	h.core.Halt("test")
	for i := 0; i < maxRunning; i++ {
		h.ended(fmt.Sprint("s", i))
		if s := h.last(fmt.Sprint("s", i)); s.State != jobs.StateCanceled {
			t.Errorf("Halt left %+v", s)
		}
	}
	if h.core.ActiveCalls() != 0 {
		h.waitFor("the count to settle", func() bool { return h.core.ActiveCalls() == 0 })
	}
}

func TestCancelAnswersEveryCase(t *testing.T) {
	h := newHarness(t)
	h.on("t.slow", "t.ask", "t.auto")
	cancel := func(id string) { _ = h.handle(protocol.TypeJobCancel, protocol.JobCancelPayload{JobID: id}) }

	h.submit("running", "t.slow", "app", nil)
	cancel("running")
	h.ended("running")
	if s := h.last("running"); s.State != jobs.StateCanceled {
		t.Errorf("running: %+v", s)
	}

	h.submit("waiting", "t.ask", "app", nil)
	id := h.pendingID()
	cancel("waiting")
	if s := h.last("waiting"); s.State != jobs.StateCanceled {
		t.Errorf("waiting: %+v", s)
	}
	if err := h.core.Decide(id, Decision{Approve: true}); err == nil {
		t.Error("a canceled job could still be approved")
	}

	h.submit("done", "t.auto", "app", nil)
	h.ended("done")
	cancel("done")
	if got := h.states("done"); !strings.HasSuffix(got, "completed completed") {
		t.Errorf("done: %s; canceling must not rewrite the outcome", got)
	}
	cancel("never")
	if s := h.last("never"); s.State != jobs.StateFailed || s.Code != protocol.CodeNotFound {
		t.Errorf("unknown: %+v", s)
	}
}

func TestOutcomesAreHeldWhileOfflineAndDeliveredInOrder(t *testing.T) {
	h := newHarness(t)
	h.on("t.ask", "files.write")
	h.submit("j", "t.ask", "app", nil)
	h.fx.setDown(true)
	h.core.NoteDisconnected()
	if err := h.core.Decide(h.pendingID(), Decision{Approve: true}); err != nil {
		t.Fatal(err)
	}
	h.waitFor("the job to finish offline", func() bool { j, _ := h.core.jb.Get("j"); return jobs.Terminal(j.State) })
	h.fx.setDown(false)
	if err := h.core.OnConnected(context.Background()); err != nil {
		t.Fatal(err)
	}
	h.ended("j")
	if got := h.states("j"); got != "submitted input-required running completed" {
		t.Errorf("states = %s", got)
	}
}

func TestUnpairDropsWaitingWorkAndUndeliveredResults(t *testing.T) {
	h := newHarness(t)
	h.on("t.ask")
	h.submit("j", "t.ask", "app", nil)
	h.fx.setDown(true)
	h.core.NoteUnpaired()
	if len(h.core.PendingApprovals()) != 0 {
		t.Error("a request from the old gateway is still waiting")
	}
	before := len(h.fx.sent)
	h.fx.setDown(false)
	if err := h.core.OnConnected(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := len(all[protocol.JobStatusPayload](h.fx, protocol.TypeJobStatus)); len(h.fx.sent) != before+1 {
		t.Errorf("the next gateway was told about the last one's work (%d statuses)", n)
	}
}

func TestNothingStartsThatCannotBeAudited(t *testing.T) {
	h := newHarness(t)
	h.on("t.ask")
	h.submit("j", "t.ask", "app", nil)
	id := h.pendingID()
	if err := h.aud.Close(); err != nil {
		t.Fatal(err)
	}
	_ = h.core.Decide(id, Decision{Approve: true})
	if s := h.last("j"); s.State != jobs.StateFailed || s.Code != protocol.CodeInternal {
		t.Errorf("status = %+v", s)
	}
	if _, err := os.Stat(filepath.Join(h.ws, "ran")); err == nil {
		t.Error("a command ran without an audit record")
	}
}

func TestHeartbeatAndSnapshot(t *testing.T) {
	h := newHarness(t)
	if err := h.core.Heartbeat(context.Background()); err != nil {
		t.Fatal(err)
	}
	if hb := all[protocol.HeartbeatPayload](h.fx, protocol.TypeHeartbeat); len(hb) != 1 || hb[0].State != "ready" {
		t.Errorf("heartbeat = %+v", hb)
	}
	h.on("files.write")
	h.call("c", "files.write", "app", map[string]any{"path": "a", "content": "x"})
	raw, err := json.Marshal(h.core.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"tools_on":1`, `"tool":"files.write"`, `"paired":true`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("snapshot is missing %s: %s", want, raw)
		}
	}
}
