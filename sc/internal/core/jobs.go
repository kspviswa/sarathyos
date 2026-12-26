package core

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"sarathyos/sc/internal/allowlist"
	"sarathyos/sc/internal/audit"
	"sarathyos/sc/internal/jobs"
	"sarathyos/sc/internal/protocol"
	"sarathyos/sc/internal/registry"
)

// This file is the job half of the dispatch table (spec section 7). A run job
// takes the same road as a tool call: look up, validate arguments, check scope,
// Evaluate, audit, and only then act.

// Cancellation causes, so a finished run can say who stopped it.
var (
	errCanceledByGateway = errors.New("canceled by gateway")
	errNodeShutdown      = errors.New("canceled: the node is shutting down")
)

// cancelWait bounds how long job.cancel waits for the child to be gone. It
// exceeds the runner's own pipe grace, so it only expires on an unkillable child.
const cancelWait = 5 * time.Second

// maxArtifactRef keeps an artifact frame well under the gateway's frame cap even
// when JSON escaping inflates the captured tail.
const maxArtifactRef = 96 << 10

// submitPayload is job.submit (protos/messages/job.submit.payload.schema.json).
type submitPayload struct {
	JobID     string          `json:"job_id"`
	Type      string          `json:"type"`
	Workspace string          `json:"workspace"`
	Spec      json.RawMessage `json:"spec"`
	EnvRefs   []string        `json:"env_refs"`
}

// runRequest is a run job as submitted. It is what gets parked on an approval:
// the resolved command is deliberately not kept, so a resume resolves the
// workspace again instead of trusting what it pointed at before the wait.
type runRequest struct {
	JobID     string
	Template  string
	Workspace string
	Args      map[string]any
}

// runPlan is a request that passed every check except policy.
type runPlan struct {
	capability string
	workspace  string
	command    jobs.Command
}

// runningJob is the handle job.cancel and shutdown use.
type runningJob struct {
	cancel context.CancelCauseFunc
	done   chan struct{}
}

// outFrame is a job frame the link could not take.
type outFrame struct {
	Type    protocol.MessageType
	Payload any
}

// handleJobSubmit records a job and, when its type has an executor, runs it. A
// type without one is recorded and reported plainly as having no runner.
func (c *Core) handleJobSubmit(ctx context.Context, env protocol.Envelope) error {
	var p submitPayload
	if err := json.Unmarshal(env.Payload, &p); err != nil {
		return c.sendToolResult(ctx, env.ID, "job-submit", false, nil, err.Error(),
			protocol.CodeInvalidArguments)
	}
	if p.Type == jobs.TypeRun {
		return c.submitRun(ctx, env.ID, p)
	}
	job, err := c.recordSubmission(ctx, env.ID, p)
	if err != nil {
		return err
	}
	if job == nil {
		return nil
	}
	return c.sendToolResult(ctx, env.ID, job.ID, true, job.Document(), "", "")
}

// recordSubmission puts a job in the table, audits it and reports `submitted`.
// A nil job with a nil error means the submission was refused and answered.
func (c *Core) recordSubmission(ctx context.Context, envID string, p submitPayload) (*jobs.Job, error) {
	job, err := c.jb.Submit(p.JobID, p.Type, p.Workspace)
	if err != nil {
		c.record(audit.Entry{
			Action: audit.ActionJobEvent, Outcome: audit.OutcomeBlocked,
			JobID: p.JobID, Detail: err.Error(),
		})
		return nil, c.sendToolResult(ctx, envID, p.JobID, false, nil, err.Error(),
			protocol.CodeInvalidArguments)
	}
	c.record(audit.Entry{
		Action: audit.ActionJobEvent, Outcome: audit.OutcomeOK, JobID: job.ID,
		Detail: "job submitted (" + job.Type + "); " + job.Runner,
	})
	c.reportJob(job)
	return &job, nil
}

// submitRun validates a run job and hands it to admitRun.
//
// Validation comes before the table and before policy: a malformed job must not
// put a prompt in front of a human or spend a one-shot grant.
func (c *Core) submitRun(ctx context.Context, envID string, p submitPayload) error {
	// A reused id is checked first, because the refusal below reports `failed`
	// and that must never land on the job already holding the id.
	if _, dup := c.jb.Get(p.JobID); !dup {
		req, err := decodeRun(p)
		if err == nil {
			_, err = c.planRun(req)
		}
		if err != nil {
			return c.refuseRun(ctx, envID, p.JobID, err)
		}
		job, err := c.recordSubmission(ctx, envID, p)
		if job == nil {
			return err
		}
		return c.admitRun(ctx, envID, req)
	}
	_, err := c.recordSubmission(ctx, envID, p)
	return err
}

// refuseRun answers a submission that never became a job. The gateway ledger
// opened a row when it sent the frame, so it is told the job failed as well.
func (c *Core) refuseRun(ctx context.Context, envID, jobID string, cause error) error {
	c.record(audit.Entry{
		Action: audit.ActionJobEvent, Outcome: audit.OutcomeBlocked,
		JobID: jobID, Detail: "job refused: " + cause.Error(),
	})
	c.sendJobFrame(protocol.TypeJobStatus, map[string]any{
		"job_id": jobID, "state": jobs.StateFailed, "message": cause.Error(),
	})
	return c.sendToolResult(ctx, envID, jobID, false, nil, cause.Error(), codeForError(cause))
}

// decodeRun reads spec = {"template": name, "args": {...}}. Unknown keys are
// refused: a caller who writes "cmd" must hear that it does nothing.
func decodeRun(p submitPayload) (runRequest, error) {
	var spec struct {
		Template string         `json:"template"`
		Args     map[string]any `json:"args"`
	}
	dec := json.NewDecoder(bytes.NewReader(p.Spec))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&spec); err != nil && !errors.Is(err, io.EOF) {
		return runRequest{}, fmt.Errorf("%w: run job spec: %v", registry.ErrInvalidArgument, err)
	}
	if spec.Template == "" {
		return runRequest{}, fmt.Errorf("%w: a run job needs spec.template", registry.ErrInvalidArgument)
	}
	if len(p.EnvRefs) > 0 {
		return runRequest{}, fmt.Errorf("%w: run templates take no env_refs; no keyring value is given to them",
			registry.ErrInvalidArgument)
	}
	return runRequest{JobID: p.JobID, Template: spec.Template, Workspace: p.Workspace, Args: spec.Args}, nil
}

// planRun resolves a request into a command, or says which rule it breaks.
func (c *Core) planRun(req runRequest) (runPlan, error) {
	tpl, ok := c.opts.Templates.Get(req.Template)
	if !ok {
		return runPlan{}, fmt.Errorf("%w: no run template %q on this node (registered: %s)",
			registry.ErrNotFound, req.Template, strings.Join(c.opts.Templates.Names(), ", "))
	}
	name := tpl.Capability()
	if err := c.reg.ValidateArgs(name, req.Args); err != nil {
		return runPlan{}, fmt.Errorf("%w: %v", registry.ErrInvalidArgument, err)
	}
	// Scope before existence, so a refusal does not reveal what is on disk.
	scope, ok := c.pol.CoveringScope(name, req.Workspace)
	if !ok {
		return runPlan{}, fmt.Errorf("%w: workspace %s is outside every scope declared on this node",
			registry.ErrScopeViolation, req.Workspace)
	}
	workspace, err := resolveWorkspace(req.Workspace)
	if err != nil {
		return runPlan{}, err
	}
	// The resolved path is what the child gets, so it is what must be in scope.
	if !allowlist.Contains(scope, workspace) {
		return runPlan{}, fmt.Errorf("%w: workspace %s resolves outside its scope",
			registry.ErrScopeViolation, req.Workspace)
	}
	command, err := tpl.Build(workspace, scope, req.Args)
	if err != nil {
		return runPlan{}, err
	}
	return runPlan{capability: name, workspace: workspace, command: command}, nil
}

func resolveWorkspace(path string) (string, error) {
	if path == "~" || strings.HasPrefix(path, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve home for %q: %w", path, err)
		}
		path = filepath.Join(home, strings.TrimPrefix(path, "~"))
	}
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("%w: workspace %q must be an absolute path", registry.ErrInvalidArgument, path)
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("%w: workspace %s does not exist", registry.ErrInvalidArgument, path)
	}
	if st, err := os.Stat(resolved); err != nil || !st.IsDir() {
		return "", fmt.Errorf("%w: workspace %s is not a directory", registry.ErrInvalidArgument, path)
	}
	return resolved, nil
}

// admitRun puts a recorded job to policy and starts it, parks it or fails it. An
// approved job comes back through here, so it is planned and evaluated afresh.
func (c *Core) admitRun(ctx context.Context, envID string, req runRequest) error {
	plan, err := c.planRun(req)
	if err != nil {
		c.endJob(req.JobID, jobs.StateFailed, err.Error())
		return c.sendToolResult(ctx, envID, req.JobID, false, nil, err.Error(), codeForError(err))
	}
	decision := c.pol.Evaluate(allowlist.Request{
		Capability: plan.capability, Scope: plan.workspace,
		CallID: req.JobID, JobID: req.JobID, Actor: "gateway",
	})
	switch decision.Code {
	case allowlist.CodeAllow:
		return c.startRun(ctx, envID, req, plan, decision)

	case allowlist.CodeNeedsApproval:
		err := c.raiseApproval(ctx, envID, protocol.ToolCallPayload{
			CallID: req.JobID, Capability: plan.capability, Arguments: req.Args,
		}, decision, &req)
		if err != nil {
			c.endJob(req.JobID, jobs.StateFailed, "approval could not be requested: "+err.Error())
		}
		return err

	default:
		c.record(audit.Entry{
			Action: audit.ActionDeny, Outcome: audit.OutcomeBlocked,
			Capability: plan.capability, Scope: plan.workspace, JobID: req.JobID,
			Detail: decision.Reason,
		})
		c.endJob(req.JobID, jobs.StateFailed, decision.Reason)
		return c.sendToolResult(ctx, envID, req.JobID, false, nil, decision.Reason, decision.Code)
	}
}

// startRun moves the job to running and spawns it in the background.
func (c *Core) startRun(
	ctx context.Context, envID string,
	req runRequest, plan runPlan, decision allowlist.Decision,
) error {
	// Audited before the spawn and fatal if it cannot be: a process nobody can
	// account for is the one thing this node must not start.
	if err := c.record(audit.Entry{
		Action: audit.ActionAllow, Outcome: audit.OutcomeOK,
		Capability: plan.capability, Scope: plan.workspace, JobID: req.JobID,
		Detail: "spawn: " + decision.Reason,
		Fields: map[string]any{"argv": plan.command.Argv, "timeout_s": int(plan.command.Timeout.Seconds())},
	}); err != nil {
		reason := "not started: the audit log could not be written"
		c.endJob(req.JobID, jobs.StateFailed, reason)
		return c.sendToolResult(ctx, envID, req.JobID, false, nil, reason, protocol.CodeInternal)
	}
	job, err := c.jb.Advance(req.JobID, jobs.StateRunning, -1, "running "+req.Template)
	if err != nil {
		return c.sendToolResult(ctx, envID, req.JobID, false, nil, err.Error(), protocol.CodeInternal)
	}

	runCtx, cancel := context.WithCancelCause(c.jobCtx)
	handle := &runningJob{cancel: cancel, done: make(chan struct{})}
	c.mu.Lock()
	c.running[job.ID] = handle
	c.activeCalls++
	c.mu.Unlock()

	c.reportJob(job)
	// The child starts even if this answer is lost: the job is recorded, and its
	// outcome is delivered on the next connection.
	sendErr := c.sendToolResult(ctx, envID, job.ID, true, job.Document(), "", "")
	go c.runJob(runCtx, handle, req, plan)
	return sendErr
}

// runJob drives one child to its end and reports the evidence.
func (c *Core) runJob(ctx context.Context, handle *runningJob, req runRequest, plan runPlan) {
	defer func() {
		handle.cancel(nil)
		c.mu.Lock()
		delete(c.running, req.JobID)
		c.activeCalls--
		c.mu.Unlock()
		close(handle.done)
	}()

	seq := 0
	res := jobs.Run(ctx, plan.command, func(e jobs.Event) {
		// Live output is best effort: a frame lost to a dropped link is not
		// replayed, but seq shows the gap and the artifact keeps the tail.
		_ = c.send(context.Background(), protocol.TypeJobEvents, protocol.NewID(), map[string]any{
			"job_id": req.JobID, "seq": seq, "kind": e.Kind, "data": e.Data,
		})
		seq++
	})

	c.sendJobFrame(protocol.TypeJobArtifact, artifactPayload(req, res))

	state, message := jobs.StateFailed, res.Detail
	switch {
	case res.Reason == jobs.ReasonExited && res.ExitCode == 0:
		state = jobs.StateCompleted
	case res.Reason == jobs.ReasonCanceled:
		state, message = jobs.StateCanceled, context.Cause(ctx).Error()
	}
	c.endJob(req.JobID, state, message)
}

// artifactPayload packs the exit status and output tail into job.artifact.
//
// The schema has no result field and is a contract both ends must change
// together, so the document travels in content_ref as a data: URI. path is a
// logical name: nothing is written to the node's disk.
func artifactPayload(req runRequest, res jobs.Result) map[string]any {
	const scheme = "data:application/json;base64,"
	var ref string
	for tail := res.Tail; ; tail = tail[len(tail)/2:] {
		raw, _ := json.Marshal(map[string]any{
			"template":     req.Template,
			"exit_code":    res.ExitCode,
			"reason":       res.Reason,
			"detail":       res.Detail,
			"duration_ms":  res.Duration.Milliseconds(),
			"output_bytes": res.OutputBytes,
			"truncated":    int64(len(tail)) < res.OutputBytes,
			"tail":         strings.ToValidUTF8(tail, ""),
		})
		ref = scheme + base64.StdEncoding.EncodeToString(raw)
		if len(ref) <= maxArtifactRef || tail == "" {
			break
		}
	}
	return map[string]any{
		"job_id": req.JobID, "kind": "log",
		"path":        "run/" + req.Template + "/result.json",
		"content_ref": ref, "size_bytes": res.OutputBytes,
	}
}

// endJob records and reports a terminal state.
func (c *Core) endJob(id, state, message string) {
	progress := -1
	if state == jobs.StateCompleted {
		progress = 100
	}
	job, err := c.jb.Advance(id, state, progress, message)
	if err != nil {
		c.log.Error("job state not recorded", "job", id, "err", err)
		return
	}
	outcome := audit.OutcomeOK
	if state != jobs.StateCompleted {
		outcome = audit.OutcomeError
	}
	c.record(audit.Entry{
		Action: audit.ActionJobEvent, Outcome: outcome, JobID: id,
		Detail: "job " + state + ": " + message,
	})
	c.reportJob(job)
}

func (c *Core) reportJob(job jobs.Job) {
	c.sendJobFrame(protocol.TypeJobStatus, map[string]any{
		"job_id": job.ID, "state": job.State, "progress": fraction(job.Progress),
		"message": job.Message,
	})
}

// sendJobFrame sends a state-bearing job frame, holding it for the next
// connection when the link is down. Order is kept, because the ledger rejects
// submitted → completed when the `running` between them went missing.
//
// The outbox needs no cap: a node that cannot reach the gateway cannot be handed
// new jobs, so it holds at most a few frames for each job already accepted.
func (c *Core) sendJobFrame(t protocol.MessageType, payload any) {
	c.outMu.Lock()
	defer c.outMu.Unlock()
	c.outbox = append(c.outbox, outFrame{Type: t, Payload: payload})
	c.drainLocked(context.Background())
}

// flushJobFrames delivers what the last link could not.
func (c *Core) flushJobFrames(ctx context.Context) {
	c.outMu.Lock()
	defer c.outMu.Unlock()
	c.drainLocked(ctx)
}

func (c *Core) drainLocked(ctx context.Context) {
	for len(c.outbox) > 0 {
		c.mu.RLock()
		up := c.transport != nil && c.transport.Connected()
		c.mu.RUnlock()
		if !up {
			return
		}
		f := c.outbox[0]
		if err := c.send(ctx, f.Type, protocol.NewID(), f.Payload); err != nil {
			c.mu.RLock()
			up = c.transport.Connected()
			c.mu.RUnlock()
			if !up {
				return
			}
			// The link is fine, so this frame is what cannot be sent. Holding it
			// would block every later job's status behind it.
			c.log.Error("dropping an undeliverable job frame", "type", f.Type, "err", err)
		}
		c.outbox = c.outbox[1:]
	}
}

// handleJobCancel cancels a job: a running child is killed first, so `canceled`
// is only reported once nothing is left executing.
func (c *Core) handleJobCancel(ctx context.Context, env protocol.Envelope) error {
	var p struct {
		JobID string `json:"job_id"`
	}
	if err := json.Unmarshal(env.Payload, &p); err != nil {
		return c.sendToolResult(ctx, env.ID, p.JobID, false, nil, err.Error(),
			protocol.CodeInvalidArguments)
	}

	c.mu.Lock()
	handle := c.running[p.JobID]
	// A parked job loses its approval too: a late "approve" must not start work
	// that was already called off.
	for id, call := range c.pendingCalls {
		if call.Run != nil && call.Run.JobID == p.JobID {
			delete(c.pendingCalls, id)
			delete(c.pendingAppr, id)
		}
	}
	c.mu.Unlock()

	if handle != nil {
		handle.cancel(errCanceledByGateway)
		select {
		case <-handle.done:
		case <-time.After(cancelWait):
			return c.sendToolResult(ctx, env.ID, p.JobID, false, nil,
				"cancel requested, but the process has not exited yet", protocol.CodeInternal)
		}
		job, _ := c.jb.Get(p.JobID)
		if job.State != jobs.StateCanceled {
			return c.sendToolResult(ctx, env.ID, p.JobID, false, nil,
				fmt.Sprintf("job %s had already %s", job.ID, job.State), protocol.CodeNotFound)
		}
		return c.sendToolResult(ctx, env.ID, job.ID, true, job.Document(), "", "")
	}

	job, err := c.jb.Advance(p.JobID, jobs.StateCanceled, -1, errCanceledByGateway.Error())
	if err != nil {
		return c.sendToolResult(ctx, env.ID, p.JobID, false, nil, err.Error(),
			protocol.CodeNotFound)
	}
	c.record(audit.Entry{
		Action: audit.ActionJobEvent, Outcome: audit.OutcomeOK, JobID: job.ID,
		Detail: "job canceled",
	})
	c.reportJob(job)
	return c.sendToolResult(ctx, env.ID, job.ID, true, job.Document(), "", "")
}

// StopJobs kills every running job and waits, up to timeout, for each to be
// reported. Children lead their own process groups, so without this they would
// survive the daemon with nobody left to account for them.
func (c *Core) StopJobs(timeout time.Duration) {
	c.jobStop(errNodeShutdown)
	c.mu.RLock()
	handles := make([]*runningJob, 0, len(c.running))
	for _, h := range c.running {
		handles = append(handles, h)
	}
	c.mu.RUnlock()
	deadline := time.After(timeout)
	for _, h := range handles {
		select {
		case <-h.done:
		case <-deadline:
			c.log.Warn("a job outlived the shutdown wait")
			return
		}
	}
}
