package core

import (
	"errors"
	"fmt"
	"sort"
	"time"

	"sarathyos/sc/internal/allowlist"
	"sarathyos/sc/internal/audit"
	"sarathyos/sc/internal/jobs"
	"sarathyos/sc/internal/protocol"
)

// This file is the owner's half of policy (docs/DESIGN.md section 3): work that
// needs consent waits here until somebody at this machine decides. The gateway
// is told that a request is waiting and how it ended. No frame can answer one.

const (
	defaultApprovalTTL = 15 * time.Minute
	// maxPending stops a caller from burying the request that matters under a
	// pile of others, which is how approval prompts get waved through.
	maxPending = 20
)

// approval is one parked request, exactly as it was received. It is planned again
// after the decision, so nothing resolved before the wait is trusted.
type approval struct {
	ID         string
	Call       *toolRequest
	Job        *jobRequest
	Capability string
	Workspace  string
	Arguments  map[string]any
	Command    []string
	// Stdin is what a coding agent would be told; the owner must see it to judge.
	Stdin     string
	RaisedAt  time.Time
	ExpiresAt time.Time
	timer     *time.Timer
}

func (a *approval) callID() string {
	if a.Call != nil {
		return a.Call.CallID
	}
	return ""
}

func (a *approval) jobID() string {
	if a.Job != nil {
		return a.Job.JobID
	}
	return ""
}

// errTooManyPending is answered as `busy`.
var errTooManyPending = errors.New("too many requests are already waiting for the owner of this node")

// park holds a request for the owner and tells the gateway it is waiting.
func (c *Core) park(a *approval, reason string) error {
	now := c.now()
	a.ID = "appr-" + protocol.RandomToken(4)
	a.RaisedAt, a.ExpiresAt = now, now.Add(c.opts.ApprovalTTL)

	c.mu.Lock()
	if len(c.approvals) >= maxPending {
		c.mu.Unlock()
		return errTooManyPending
	}
	c.approvals[a.ID] = a
	a.timer = time.AfterFunc(c.opts.ApprovalTTL, func() { c.expire(a.ID) })
	c.mu.Unlock()

	c.record(audit.Entry{
		Action: audit.ActionNeedsApprove, Outcome: audit.OutcomeBlocked,
		Capability: a.Capability, Scope: a.Workspace, CallID: a.callID(), JobID: a.jobID(),
		Detail: "waiting for the owner (" + a.ID + ")",
	})
	c.sendState(protocol.TypeApprovalRequest, protocol.ApprovalRequestPayload{
		ID: a.ID, Capability: a.Capability, Workspace: a.Workspace, Reason: reason,
		CallID: a.callID(), JobID: a.jobID(), ExpiresAt: a.ExpiresAt.UTC().Format(TimeLayout),
	})
	return nil
}

// take removes a pending approval. Whoever gets it is the only one to act on it.
func (c *Core) take(id string) (*approval, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	a, ok := c.approvals[id]
	if ok {
		a.timer.Stop()
		delete(c.approvals, id)
	}
	return a, ok
}

// Decision is what the owner chose. Lasting says how long the same tool may run
// again in the same workspace without asking.
type Decision struct {
	Approve bool
	For     time.Duration
	Always  bool
	Source  string
}

// Decide applies the owner's answer. It is reachable only from the local control
// surface.
func (c *Core) Decide(id string, d Decision) error {
	a, ok := c.take(id)
	if !ok {
		return fmt.Errorf("no request %q is waiting; it may have expired or been answered already", id)
	}
	if !d.Approve {
		c.record(audit.Entry{
			Action: audit.ActionDeny, Outcome: audit.OutcomeBlocked, Actor: "owner",
			Capability: a.Capability, Scope: a.Workspace, CallID: a.callID(), JobID: a.jobID(),
			Detail: "the owner denied " + a.ID,
		})
		c.closeApproval(a, protocol.OutcomeDenied, protocol.CodeDenied, "the node's owner denied this request")
		return nil
	}
	c.record(audit.Entry{
		Action: audit.ActionNeedsApprove, Outcome: audit.OutcomeOK, Actor: "owner",
		Capability: a.Capability, Scope: a.Workspace, CallID: a.callID(), JobID: a.jobID(),
		Detail: "the owner approved " + a.ID,
	})
	c.sendState(protocol.TypeApprovalUpdate, protocol.ApprovalUpdatePayload{ID: a.ID, Outcome: protocol.OutcomeApproved})

	var grantErr error
	if d.Always || d.For > 0 {
		// The approved request runs either way; only the standing permission failed.
		if _, err := c.Grant(a.Capability, a.Workspace, d); err != nil {
			grantErr = fmt.Errorf("the request was approved, but not remembered: %w", err)
		}
	}
	// The daemon's lifetime, not the click's: the browser may be gone in a moment.
	if a.Call != nil {
		c.runCall(c.jobCtx, *a.Call, a.ID)
	} else {
		c.admitJob(*a.Job, a.ID)
	}
	return grantErr
}

// Grant lets a tool run without asking, for a while or until revoked.
func (c *Core) Grant(capability, workspace string, d Decision) (allowlist.Grant, error) {
	g := allowlist.Grant{Capability: capability, Mode: allowlist.ModePerpetual, Source: d.Source}
	declared, ok := c.reg.Get(capability)
	if !ok {
		return allowlist.Grant{}, fmt.Errorf("this node has no tool named %q", capability)
	}
	if declared.NeedsWorkspace != (workspace != "") {
		if workspace == "" {
			return allowlist.Grant{}, fmt.Errorf("%s works inside a workspace; say which one", capability)
		}
		return allowlist.Grant{}, fmt.Errorf("%s does not take a workspace", capability)
	}
	if workspace != "" {
		workspaces, _, _ := c.folders()
		path, ok := workspaces[workspace]
		if !ok {
			return allowlist.Grant{}, fmt.Errorf("no workspace named %q", workspace)
		}
		g.Scope = &path
	}
	if d.For > 0 {
		ttl := int(d.For.Seconds())
		g.Mode, g.TTL = allowlist.ModeTime, &ttl
	}
	g, err := c.pol.AddGrant(g)
	if err != nil {
		return g, err
	}
	c.record(audit.Entry{
		Action: audit.ActionGrantCreate, Outcome: audit.OutcomeOK, Actor: "owner",
		Capability: capability, Scope: workspace, Detail: "grant " + g.ID + " (" + g.Mode + ")",
	})
	return g, nil
}

func (c *Core) expire(id string) {
	a, ok := c.take(id)
	if !ok {
		return
	}
	c.record(audit.Entry{
		Action: audit.ActionNeedsApprove, Outcome: audit.OutcomeBlocked,
		Capability: a.Capability, Scope: a.Workspace, CallID: a.callID(), JobID: a.jobID(),
		Detail: a.ID + " expired unanswered",
	})
	c.closeApproval(a, protocol.OutcomeExpired, protocol.CodeExpired, "nobody at the node answered in time")
}

// closeApproval reports a request that will not run.
func (c *Core) closeApproval(a *approval, outcome, code, reason string) {
	c.sendState(protocol.TypeApprovalUpdate, protocol.ApprovalUpdatePayload{ID: a.ID, Outcome: outcome})
	if a.Call != nil {
		c.answer(*a.Call, nil, code, reason)
		return
	}
	c.endJob(a.Job.JobID, jobs.StateFailed, reason, code, nil)
}

// cancelApprovals withdraws matching requests without running them.
func (c *Core) cancelApprovals(match func(*approval) bool, reason string) {
	c.mu.RLock()
	var ids []string
	for id, a := range c.approvals {
		if match(a) {
			ids = append(ids, id)
		}
	}
	c.mu.RUnlock()
	for _, id := range ids {
		if a, ok := c.take(id); ok {
			c.closeApproval(a, protocol.OutcomeCanceled, protocol.CodeDenied, reason)
		}
	}
}

// PendingApprovals returns requests awaiting the owner, oldest first, with
// everything needed to decide.
func (c *Core) PendingApprovals() []map[string]any {
	c.mu.RLock()
	list := make([]*approval, 0, len(c.approvals))
	for _, a := range c.approvals {
		list = append(list, a)
	}
	c.mu.RUnlock()
	sort.Slice(list, func(i, j int) bool { return list[i].RaisedAt.Before(list[j].RaisedAt) })
	out := make([]map[string]any, 0, len(list))
	for _, a := range list {
		out = append(out, map[string]any{
			"id": a.ID, "tool": a.Capability, "workspace": a.Workspace,
			"arguments": a.Arguments, "command": a.Command, "stdin": a.Stdin,
			"call_id": a.callID(), "job_id": a.jobID(),
			"raised_at":  a.RaisedAt.UTC().Format(TimeLayout),
			"expires_at": a.ExpiresAt.UTC().Format(TimeLayout),
		})
	}
	return out
}

// Halt stops everything the gateway started: running commands and waiting
// requests. Used when the node stops trusting it, or the other way round.
func (c *Core) Halt(reason string) { c.halt(reason, func(string) bool { return true }) }

// halt does the same for the workspaces that match.
func (c *Core) halt(reason string, match func(workspace string) bool) {
	c.cancelApprovals(func(a *approval) bool { return match(a.Workspace) }, reason)
	c.mu.RLock()
	handles := make([]*runningJob, 0, len(c.running))
	for _, h := range c.running {
		if match(h.workspace) {
			handles = append(handles, h)
		}
	}
	c.mu.RUnlock()
	for _, h := range handles {
		h.cancel(errors.New("canceled: " + reason))
	}
}
