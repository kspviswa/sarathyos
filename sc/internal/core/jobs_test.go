package core

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sarathyos/sc/internal/allowlist"
	"sarathyos/sc/internal/protocol"
)

// fakeGit puts a stand-in `git` first on PATH, so these tests neither need nor
// touch a real one. The runner resolves the name at spawn time.
func fakeGit(t *testing.T, script string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "git"), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(filepath.ListSeparator)+os.Getenv("PATH"))
}

func (h *harness) grantRun(t *testing.T, template string) {
	t.Helper()
	if _, err := h.pol.AddGrant(allowlist.Grant{
		Capability: "run." + template, Scope: &h.ws,
		Mode: allowlist.ModePerpetual, Source: allowlist.SourceUI,
	}); err != nil {
		t.Fatal(err)
	}
}

func (h *harness) frame(t *testing.T, typ protocol.MessageType, payload map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(payload)
	if err := h.core.Handle(context.Background(), protocol.Envelope{
		V: protocol.Version, Type: typ, ID: "env-" + protocol.RandomToken(4),
		Node: "node-a", TS: protocol.Now(), Payload: raw,
	}); err != nil {
		t.Fatal(err)
	}
}

func (h *harness) submitRun(t *testing.T, id, workspace string, spec map[string]any) {
	t.Helper()
	h.frame(t, protocol.TypeJobSubmit, map[string]any{
		"job_id": id, "type": "run", "workspace": workspace, "spec": spec,
	})
}

func (h *harness) jobState(id string) (state, message string) {
	for _, row := range h.core.JobsSnapshot() {
		if row["id"] == id {
			return row["state"].(string), row["message"].(string)
		}
	}
	return "", ""
}

func (h *harness) waitState(t *testing.T, id, want string) string {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if state, msg := h.jobState(id); state == want {
			return msg
		}
		time.Sleep(10 * time.Millisecond)
	}
	state, msg := h.jobState(id)
	t.Fatalf("job %s is %q (%s), want %q", id, state, msg, want)
	return ""
}

// states lists the job.status transitions the gateway was told about.
func (h *harness) states(t *testing.T, id string) string {
	t.Helper()
	var out []string
	for _, env := range h.fx.of(protocol.TypeJobStatus) {
		var p struct {
			JobID string `json:"job_id"`
			State string `json:"state"`
		}
		if err := json.Unmarshal(env.Payload, &p); err != nil {
			t.Fatal(err)
		}
		if p.JobID == id {
			out = append(out, p.State)
		}
	}
	return strings.Join(out, " ")
}

func (h *harness) waitStates(t *testing.T, id, want string) {
	t.Helper()
	for i := 0; i < 500; i++ {
		if h.states(t, id) == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("job.status for %s = %q, want %q", id, h.states(t, id), want)
}

func (h *harness) artifact(t *testing.T) map[string]any {
	t.Helper()
	env, ok := h.fx.last(protocol.TypeJobArtifact)
	if !ok {
		t.Fatal("no job.artifact was sent")
	}
	var p struct {
		Ref string `json:"content_ref"`
	}
	if err := json.Unmarshal(env.Payload, &p); err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(p.Ref, "data:application/json;base64,"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func auditText(t *testing.T, h *harness) string {
	t.Helper()
	raw, err := os.ReadFile(h.aud.Path())
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestRunJobStreamsAndCompletes(t *testing.T) {
	fakeGit(t, `echo "## main"; pwd`)
	h := newHarness(t)
	h.grantRun(t, "git.status")
	h.submitRun(t, "r1", h.ws, map[string]any{"template": "git.status"})
	if res := h.lastResult(t); !res.OK {
		t.Fatalf("submit = %+v", res)
	}
	h.waitState(t, "r1", "completed")
	h.waitStates(t, "r1", "submitted running completed")

	ws, _ := filepath.EvalSymlinks(h.ws)
	var out strings.Builder
	for i, env := range h.fx.of(protocol.TypeJobEvents) {
		var p struct {
			Seq  int    `json:"seq"`
			Data string `json:"data"`
		}
		if err := json.Unmarshal(env.Payload, &p); err != nil {
			t.Fatal(err)
		}
		if p.Seq != i {
			t.Fatalf("event %d has seq %d; a gap means lost output", i, p.Seq)
		}
		out.WriteString(p.Data)
	}
	if out.String() != "## main\n"+ws+"\n" {
		t.Fatalf("streamed %q; the child must run in the workspace", out.String())
	}
	doc := h.artifact(t)
	if doc["exit_code"] != float64(0) || doc["tail"] != out.String() {
		t.Fatalf("artifact = %v", doc)
	}
	log := auditText(t, h)
	for _, want := range []string{"job submitted (run)", "spawn: ", "job completed"} {
		if !strings.Contains(log, want) {
			t.Errorf("the audit log is missing %q", want)
		}
	}
}

func TestNonZeroExitFailsTheJobWithItsRealCode(t *testing.T) {
	fakeGit(t, "echo broken >&2; exit 128")
	h := newHarness(t)
	h.grantRun(t, "git.status")
	h.submitRun(t, "r1", h.ws, map[string]any{"template": "git.status"})
	if msg := h.waitState(t, "r1", "failed"); !strings.Contains(msg, "128") {
		t.Fatalf("message = %q", msg)
	}
	if doc := h.artifact(t); doc["exit_code"] != float64(128) || doc["tail"] != "broken\n" {
		t.Fatalf("artifact = %v", doc)
	}
}

func TestRunJobRefusals(t *testing.T) {
	fakeGit(t, "echo SHOULD-NOT-RUN")
	h := newHarness(t)
	h.grantRun(t, "git.status")
	h.grantRun(t, "git.diff")
	outside := filepath.Join(filepath.Dir(h.ws), "private")
	if err := os.Symlink(outside, filepath.Join(h.ws, "escape")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, workspace string
		spec            map[string]any
		code            string
	}{
		{"unknown template", h.ws, map[string]any{"template": "rm.rf"}, protocol.CodeNotFound},
		{"no template", h.ws, map[string]any{}, protocol.CodeInvalidArguments},
		{"free-form command", h.ws, map[string]any{"template": "git.status", "cmd": "id"}, protocol.CodeInvalidArguments},
		{"argument outside the schema", h.ws, map[string]any{"template": "git.status", "args": map[string]any{"x": 1}}, protocol.CodeInvalidArguments},
		{"option injection", h.ws, map[string]any{"template": "git.diff", "args": map[string]any{"path": "--output=x"}}, protocol.CodeInvalidArguments},
		{"path outside the workspace", h.ws, map[string]any{"template": "git.diff", "args": map[string]any{"path": "../private"}}, protocol.CodeScopeViolation},
		{"workspace outside every scope", outside, map[string]any{"template": "git.status"}, protocol.CodeScopeViolation},
		{"workspace via dot-dot", h.ws + "/../private", map[string]any{"template": "git.status"}, protocol.CodeScopeViolation},
		{"workspace via symlink", filepath.Join(h.ws, "escape"), map[string]any{"template": "git.status"}, protocol.CodeScopeViolation},
		{"missing workspace", filepath.Join(h.ws, "nope"), map[string]any{"template": "git.status"}, protocol.CodeInvalidArguments},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h.fx.reset()
			h.submitRun(t, "bad", tc.workspace, tc.spec)
			if res := h.lastResult(t); res.OK || res.Code != tc.code {
				t.Fatalf("result = %+v, want code %s", res, tc.code)
			}
			if got := h.states(t, "bad"); got != "failed" {
				t.Fatalf("the ledger was told %q; it would show the job open forever", got)
			}
			if _, asked := h.fx.last(protocol.TypeApprovalRequest); asked {
				t.Fatal("an unrunnable job must not prompt a human")
			}
		})
	}
	if len(h.fx.of(protocol.TypeJobEvents)) != 0 {
		t.Fatal("a refused job executed something")
	}
}

func TestDuplicateSubmitDoesNotDisturbTheOriginal(t *testing.T) {
	fakeGit(t, "sleep 30")
	h := newHarness(t)
	h.grantRun(t, "git.status")
	h.submitRun(t, "r1", h.ws, map[string]any{"template": "git.status"})
	h.submitRun(t, "r1", h.ws, map[string]any{"template": "nonsense"})
	if res := h.lastResult(t); res.OK {
		t.Fatal("a reused job id must be refused")
	}
	if got := h.states(t, "r1"); got != "submitted running" {
		t.Fatalf("states = %q: the refusal leaked onto the running job", got)
	}
}

func TestUngrantedRunJobWaitsForApprovalThenRuns(t *testing.T) {
	fakeGit(t, "echo ok")
	for _, mode := range []string{"one", "task"} {
		t.Run(mode, func(t *testing.T) {
			h := newHarness(t)
			h.submitRun(t, "r1", h.ws, map[string]any{"template": "git.status"})
			if res := h.lastResult(t); res.Code != protocol.CodeNeedsApproval {
				t.Fatalf("result = %+v", res)
			}
			if state, _ := h.jobState("r1"); state != "submitted" {
				t.Fatalf("state = %q before anyone approved", state)
			}
			env, _ := h.fx.last(protocol.TypeApprovalRequest)
			var req protocol.ApprovalRequestPayload
			if err := json.Unmarshal(env.Payload, &req); err != nil {
				t.Fatal(err)
			}
			if req.Capability != "run.git.status" || req.JobID == nil || *req.JobID != "r1" {
				t.Fatalf("approval.request = %+v", req)
			}
			grant := req.SuggestedGrant
			grant["mode"] = mode
			h.frame(t, protocol.TypeApprovalResp, map[string]any{
				"id": req.ID, "decision": "approve", "grant": grant, "decided_by": "viswa",
			})
			h.waitState(t, "r1", "completed")

			// The approval covered one job, not every later one.
			h.submitRun(t, "r2", h.ws, map[string]any{"template": "git.status"})
			if res := h.lastResult(t); res.Code != protocol.CodeNeedsApproval {
				t.Fatalf("a %s grant authorised a second job: %+v", mode, res)
			}
		})
	}
}

func TestDeniedRunJobFailsWithoutRunning(t *testing.T) {
	fakeGit(t, "echo SHOULD-NOT-RUN")
	h := newHarness(t)
	h.submitRun(t, "r1", h.ws, map[string]any{"template": "git.status"})
	id := h.core.PendingApprovals()[0]["id"]
	h.frame(t, protocol.TypeApprovalResp, map[string]any{"id": id, "decision": "deny", "grant": nil})
	h.waitState(t, "r1", "failed")
	if len(h.fx.of(protocol.TypeJobEvents)) != 0 {
		t.Fatal("a denied job executed")
	}
}

func TestCancelKillsARunningJob(t *testing.T) {
	fakeGit(t, "echo started; sleep 30; echo SURVIVED")
	h := newHarness(t)
	h.grantRun(t, "git.status")
	h.submitRun(t, "r1", h.ws, map[string]any{"template": "git.status"})
	for i := 0; i < 500 && len(h.fx.of(protocol.TypeJobEvents)) == 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	h.frame(t, protocol.TypeJobCancel, map[string]any{"job_id": "r1"})
	if res := h.lastResult(t); !res.OK {
		t.Fatalf("cancel = %+v", res)
	}
	if state, msg := h.jobState("r1"); state != "canceled" || msg != "canceled by gateway" {
		t.Fatalf("job is %s (%s) after cancel answered ok", state, msg)
	}
	if doc := h.artifact(t); doc["reason"] != "canceled" || doc["tail"] != "started\n" {
		t.Fatalf("artifact = %v", doc)
	}
}

func TestCancelingAParkedJobWithdrawsItsApproval(t *testing.T) {
	fakeGit(t, "echo SHOULD-NOT-RUN")
	h := newHarness(t)
	h.submitRun(t, "r1", h.ws, map[string]any{"template": "git.status"})
	h.frame(t, protocol.TypeJobCancel, map[string]any{"job_id": "r1"})
	if n := len(h.core.PendingApprovals()); n != 0 {
		t.Fatalf("%d approvals left: approving one would start a canceled job", n)
	}
	h.waitState(t, "r1", "canceled")
}

// The ledger rejects submitted → completed, so a job that finishes while the
// link is down has to deliver its transitions in order once it is back.
func TestJobOutcomeSurvivesADroppedLink(t *testing.T) {
	gate := filepath.Join(t.TempDir(), "gate")
	fakeGit(t, "while [ ! -e '"+gate+"' ]; do sleep 0.05; done; echo done")
	h := newHarness(t)
	h.grantRun(t, "git.status")
	h.submitRun(t, "r1", h.ws, map[string]any{"template": "git.status"})
	h.fx.setDown(true)
	h.core.NoteDisconnected("link lost")
	if err := os.WriteFile(gate, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	h.waitState(t, "r1", "completed")
	if got := h.states(t, "r1"); got != "submitted running" {
		t.Fatalf("states while down = %q", got)
	}
	h.fx.setDown(false)
	h.core.NoteConnected()
	if err := h.core.OnConnected(context.Background()); err != nil {
		t.Fatal(err)
	}
	h.waitStates(t, "r1", "submitted running completed")
	if doc := h.artifact(t); doc["exit_code"] != float64(0) {
		t.Fatalf("artifact = %v", doc)
	}
}

func TestAParkedJobFailsWhenItsApprovalIsLost(t *testing.T) {
	h := newHarness(t)
	h.submitRun(t, "r1", h.ws, map[string]any{"template": "git.status"})
	h.fx.setDown(true)
	h.core.NoteDisconnected("link lost")
	h.waitState(t, "r1", "failed")
}

func TestStopJobsLeavesNothingRunning(t *testing.T) {
	fakeGit(t, "sleep 30")
	h := newHarness(t)
	h.grantRun(t, "git.status")
	h.submitRun(t, "r1", h.ws, map[string]any{"template": "git.status"})
	h.core.StopJobs(5 * time.Second)
	if state, msg := h.jobState("r1"); state != "canceled" || !strings.Contains(msg, "shutting down") {
		t.Fatalf("job is %s (%s) after shutdown", state, msg)
	}
}

func TestToolCallCannotReachAJobTemplate(t *testing.T) {
	h := newHarness(t)
	h.grantRun(t, "git.status")
	_ = h.core.Handle(context.Background(), h.toolCall("c1", "run.git.status", nil))
	if res := h.lastResult(t); res.OK || res.Code != protocol.CodeInvalidArguments {
		t.Fatalf("result = %+v", res)
	}
}

// Worst case for size: every byte of the tail inflates sixfold in JSON.
func TestArtifactFrameStaysBounded(t *testing.T) {
	fakeGit(t, `head -c 40000 /dev/zero | tr '\0' '\001'`)
	h := newHarness(t)
	h.grantRun(t, "git.status")
	h.submitRun(t, "r1", h.ws, map[string]any{"template": "git.status"})
	h.waitState(t, "r1", "completed")
	env, _ := h.fx.last(protocol.TypeJobArtifact)
	if len(env.Payload) > 128<<10 {
		t.Fatalf("artifact is %d bytes; the gateway drops frames over 256KiB", len(env.Payload))
	}
	if doc := h.artifact(t); doc["truncated"] != true || doc["tail"] == "" {
		t.Fatal("the trimmed tail must be kept and marked truncated")
	}
}
