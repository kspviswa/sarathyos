package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"sarathyos/sc/internal/allowlist"
	"sarathyos/sc/internal/audit"
	"sarathyos/sc/internal/jobs"
	"sarathyos/sc/internal/protocol"
	"sarathyos/sc/internal/registry"
)

// This file is the job half of the dispatch table (docs/PROTOCOL.md section 7). A
// job takes the same road as a tool call: look up, validate arguments, resolve
// the workspace, Evaluate, audit, and only then act. Every answer is a job.status.

// Cancellation causes, so a finished run can say who stopped it.
var (
	errCanceledByGateway = errors.New("canceled by the gateway")
	errNodeShutdown      = errors.New("canceled: the node is shutting down")
)

// maxRunning bounds concurrent commands. Each can be a full build, and a caller
// that loops should meet a refusal rather than take the machine down.
const maxRunning = 4

// jobRequest is a job as submitted. It is what gets parked on an approval.
type jobRequest = protocol.JobSubmitPayload

// runningJob is the handle job.cancel and shutdown use.
type runningJob struct {
	cancel    context.CancelCauseFunc
	done      chan struct{}
	workspace string
}

// handleJobSubmit records a job and starts it, parks it or refuses it.
func (c *Core) handleJobSubmit(env protocol.Envelope) error {
	var req jobRequest
	if err := json.Unmarshal(env.Payload, &req); err != nil {
		return fmt.Errorf("core: decode job.submit: %w", err)
	}
	// A job_id seen before is answered with where that job stands. The gateway can
	// therefore resend after a dropped link without starting the work twice.
	if job, dup := c.jb.Get(req.JobID); dup {
		c.reportJob(job)
		return nil
	}
	job, err := c.jb.Submit(req.JobID, req.Capability, req.Workspace)
	if err != nil {
		return err
	}
	// Validation comes before policy: a malformed job must not put a prompt in
	// front of a person.
	if _, _, err := c.planJob(req); err != nil {
		c.refuseJob(req, err)
		return nil
	}
	c.reportJob(job)
	c.admitJob(req, "")
	return nil
}

func (c *Core) refuseJob(req jobRequest, cause error) {
	c.record(audit.Entry{
		Action: audit.ActionDeny, Outcome: audit.OutcomeBlocked,
		Capability: req.Capability, Scope: req.Workspace, JobID: req.JobID, Detail: cause.Error(),
	})
	c.endJob(req.JobID, jobs.StateFailed, cause.Error(), codeForError(cause), nil)
}

// planJob resolves a request into a command, or says which rule it breaks.
func (c *Core) planJob(req jobRequest) (jobs.Command, location, error) {
	declared, err := c.lookup(req.Capability, registry.KindJob, req.Arguments)
	if err != nil {
		return jobs.Command{}, location{}, err
	}
	tpl, ok := c.opts.Templates.Get(req.Capability)
	if !ok {
		return jobs.Command{}, location{}, fmt.Errorf("%w: %s has no command on this node", registry.ErrNotFound, req.Capability)
	}
	loc, err := c.locate(declared, req.Workspace, nil)
	if err != nil {
		return jobs.Command{}, location{}, err
	}
	dir, scope := loc.root, loc.root
	if !declared.NeedsWorkspace {
		dir, scope = c.opts.NeutralDir, c.opts.NeutralDir
	}
	cmd, err := tpl.Build(dir, scope, req.Arguments)
	if err != nil {
		return jobs.Command{}, loc, err
	}
	if cmd.Sandbox != nil {
		if err := jobs.SandboxAvailable(); err != nil {
			return jobs.Command{}, loc, fmt.Errorf("%w: %w", registry.ErrDisabled, err)
		}
		cmd.Sandbox.ControlPort, cmd.Sandbox.Hidden = c.opts.ControlPort, c.opts.Private
		cmd.Sandbox.Excluded = loc.excluded
	}
	if len(tpl.Keys) > 0 && c.opts.OwnLogin != nil && c.opts.OwnLogin(tpl.Name) {
		cmd.UseLogin(tpl.Login)
	} else if len(tpl.Keys) > 0 {
		var name, value string
		ok := false
		if c.opts.ToolKey != nil {
			name, value, ok = c.opts.ToolKey(tpl.Name)
		}
		if !ok || !slices.Contains(tpl.Keys, name) {
			return jobs.Command{}, loc, fmt.Errorf("%w: %s has no key on this node; its owner can add one with 'sc key set %s'",
				registry.ErrDisabled, tpl.Name, tpl.Name)
		}
		cmd.Env = append(cmd.Env, name+"="+value)
		cmd.Secrets = append(cmd.Secrets, value)
	}
	return cmd, loc, nil
}

// admitJob puts a recorded job to policy. approvalID is set when the owner has
// just approved it, in which case it comes through here a second time and is
// planned and evaluated afresh.
func (c *Core) admitJob(req jobRequest, approvalID string) {
	cmd, loc, err := c.planJob(req)
	if err != nil {
		c.refuseJob(req, err)
		return
	}
	decision := c.pol.Evaluate(allowlist.Request{
		Capability: req.Capability, Scope: loc.resource, JobID: req.JobID, Actor: "gateway", Approval: approvalID,
	})
	switch decision.Code {
	case allowlist.CodeAllow:
		c.startJob(req, cmd, loc.folderRev, decision)
	case allowlist.CodeNeedsApproval:
		// State first: the owner may answer the moment the request is visible.
		c.moveJob(req.JobID, jobs.StateInputRequired, decision.Reason, protocol.CodeNeedsApproval, nil)
		err := c.park(&approval{
			Job: &req, Capability: req.Capability, Workspace: req.Workspace,
			Arguments: req.Arguments, Command: cmd.Argv, Stdin: cmd.Stdin,
		}, decision.Reason)
		if err != nil {
			c.endJob(req.JobID, jobs.StateFailed, err.Error(), protocol.CodeBusy, nil)
		}
	default:
		c.record(audit.Entry{
			Action: audit.ActionDeny, Outcome: audit.OutcomeBlocked,
			Capability: req.Capability, Scope: req.Workspace, JobID: req.JobID, Detail: decision.Reason,
		})
		c.endJob(req.JobID, jobs.StateFailed, decision.Reason, decision.Code, nil)
	}
}

// startJob spawns the command in the background.
func (c *Core) startJob(req jobRequest, cmd jobs.Command, folderRev int, decision allowlist.Decision) {
	runCtx, cancel := context.WithCancelCause(c.jobCtx)
	handle := &runningJob{cancel: cancel, done: make(chan struct{}), workspace: req.Workspace}
	c.mu.Lock()
	if folderRev != c.folderRev {
		c.mu.Unlock()
		cancel(nil)
		c.endJob(req.JobID, jobs.StateFailed, "the owner changed the folders on this node; try again", protocol.CodeDenied, nil)
		return
	}
	if len(c.running) >= maxRunning {
		c.mu.Unlock()
		cancel(nil)
		c.endJob(req.JobID, jobs.StateFailed,
			fmt.Sprintf("this node is already running %d jobs", maxRunning), protocol.CodeBusy, nil)
		return
	}
	c.running[req.JobID] = handle
	c.activeCalls++
	c.mu.Unlock()
	release := func() {
		cancel(nil)
		c.mu.Lock()
		delete(c.running, req.JobID)
		c.activeCalls--
		c.mu.Unlock()
		close(handle.done)
	}

	// Audited before the spawn and fatal if it cannot be: a process nobody can
	// account for is the one thing this node must not start.
	fields := map[string]any{"argv": cmd.Argv, "timeout_s": int(cmd.Timeout.Seconds()), "sandboxed": cmd.Sandbox != nil}
	if cmd.Stdin != "" {
		fields["stdin"] = cmd.Stdin
	}
	if err := c.record(audit.Entry{
		Action: audit.ActionAllow, Outcome: audit.OutcomeOK,
		Capability: req.Capability, Scope: req.Workspace, JobID: req.JobID,
		Detail: "spawn: " + decision.Reason,
		Fields: fields,
	}); err != nil {
		release()
		c.endJob(req.JobID, jobs.StateFailed, "not started: the audit log could not be written", protocol.CodeInternal, nil)
		return
	}
	if !c.moveJob(req.JobID, jobs.StateRunning, "running", "", nil) {
		release() // canceled in the meantime
		return
	}
	go func() {
		// Finish the job before releasing it, so a cancel that waited on the handle
		// finds the final state.
		defer release()
		c.runJob(runCtx, req.JobID, cmd)
	}()
}

// runJob drives one child to its end and reports the evidence.
func (c *Core) runJob(ctx context.Context, id string, cmd jobs.Command) {
	seq := 0
	res := jobs.Run(ctx, cmd, func(e jobs.Event) {
		// Live output is best effort: a frame lost to a dropped link is not
		// replayed, but seq shows the gap and the final output keeps the tail.
		_ = c.send(context.Background(), protocol.TypeJobEvents, protocol.NewID(),
			protocol.JobEventPayload{JobID: id, Seq: seq, Kind: e.Kind, Data: e.Data})
		seq++
	})

	state, message, code := jobs.StateFailed, res.Detail, protocol.CodeOK
	switch {
	case res.Reason == jobs.ReasonExited && res.ExitCode == 0:
		state = jobs.StateCompleted
	case res.Reason == jobs.ReasonCanceled:
		state, message = jobs.StateCanceled, context.Cause(ctx).Error()
	case res.Reason == jobs.ReasonSpawnError:
		code = protocol.CodeInternal
	}
	c.endJob(id, state, message, code, map[string]any{
		"exit_code": res.ExitCode, "reason": res.Reason,
		"log_tail": strings.ToValidUTF8(res.Tail, ""), "output_bytes": res.OutputBytes,
		"truncated":   int64(len(res.Tail)) < res.OutputBytes,
		"duration_ms": res.Duration.Milliseconds(),
	})
}

// moveJob records and reports a transition. False means the job could not make
// it, normally because it ended first.
func (c *Core) moveJob(id, state, message, code string, output map[string]any) bool {
	job, err := c.jb.Advance(id, state, message, code, output)
	if err != nil {
		c.log.Debug("job state not recorded", "job", id, "err", err)
		return false
	}
	c.reportJob(job)
	return true
}

// endJob records and reports a terminal state.
func (c *Core) endJob(id, state, message, code string, output map[string]any) {
	outcome := audit.OutcomeOK
	if state != jobs.StateCompleted {
		outcome = audit.OutcomeError
	}
	c.record(audit.Entry{
		Action: audit.ActionJobEvent, Outcome: outcome, JobID: id, Detail: "job " + state + ": " + message,
	})
	c.moveJob(id, state, message, code, output)
}

func (c *Core) reportJob(job jobs.Job) {
	c.sendState(protocol.TypeJobStatus, protocol.JobStatusPayload{
		JobID: job.ID, State: job.State, Message: job.Message, Code: job.Code, Output: job.Output,
	})
}

// handleJobCancel cancels a job. `canceled` is only reported once nothing is left
// executing; a job that had already ended is answered with how it ended.
func (c *Core) handleJobCancel(env protocol.Envelope) error {
	var p protocol.JobCancelPayload
	if err := json.Unmarshal(env.Payload, &p); err != nil {
		return fmt.Errorf("core: decode job.cancel: %w", err)
	}
	job, known := c.jb.Get(p.JobID)
	if !known {
		c.sendState(protocol.TypeJobStatus, protocol.JobStatusPayload{
			JobID: p.JobID, State: jobs.StateFailed, Code: protocol.CodeNotFound,
			Message: "this node does not know that job; it may have restarted since",
		})
		return nil
	}
	if c.interrupt(p.JobID) {
		// runJob reports the outcome when the process is really gone. Waiting here
		// would hold up every other frame.
		return nil
	}
	if jobs.Terminal(job.State) {
		c.reportJob(job)
		return nil
	}
	// Waiting for the owner: withdraw the question, so a late yes starts nothing.
	c.mu.RLock()
	var pending string
	for id, a := range c.approvals {
		if a.jobID() == p.JobID {
			pending = id
		}
	}
	c.mu.RUnlock()
	if _, ok := c.take(pending); ok {
		c.sendState(protocol.TypeApprovalUpdate, protocol.ApprovalUpdatePayload{ID: pending, Outcome: protocol.OutcomeCanceled})
	}
	// Even if the owner answered a moment ago: a canceled job cannot move to
	// running, and one that just did is interrupted.
	c.endJob(p.JobID, jobs.StateCanceled, errCanceledByGateway.Error(), "", nil)
	c.interrupt(p.JobID)
	return nil
}

func (c *Core) interrupt(id string) bool {
	c.mu.RLock()
	handle := c.running[id]
	c.mu.RUnlock()
	if handle != nil {
		handle.cancel(errCanceledByGateway)
	}
	return handle != nil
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
