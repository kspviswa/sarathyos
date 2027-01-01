// Package core is the SC engine: it wires the protocol client to the capability
// registry, the allowlist engine, the job table and the audit log, and owns the
// strict inbound dispatch table (docs/PROTOCOL.md sections 4 to 8).
//
// Three invariants live here:
//
//  1. **Everything inbound is schema-validated before dispatch.** The codec does
//     it; this package accepts only the frame types a gateway may send.
//  2. **Every invocation goes through allowlist.Evaluate.** There is no second
//     path into an adapter or a command.
//  3. **Every decision is audited before the caller is answered.**
package core

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"sarathyos/sc/internal/allowlist"
	"sarathyos/sc/internal/audit"
	"sarathyos/sc/internal/folders"
	"sarathyos/sc/internal/jobs"
	"sarathyos/sc/internal/protocol"
	"sarathyos/sc/internal/registry"
)

// Version is the SC build version sent at login.
const Version = "0.2.0"

// TimeLayout matches the protocol envelope timestamp encoding. Timestamps the SC
// writes into audit entries, job rows and the status snapshot all use it so a
// single parser reads every timestamp in the system.
const TimeLayout = protocol.TimeLayout

// Connection states surfaced to `scctl status` and the shell UI.
const (
	StateUnpaired     = "unpaired"
	StateDisconnected = "disconnected"
	StateReady        = "ready"
	StateRefused      = "refused"
)

// Transport is the outbound link. protocol.Client satisfies it through a thin
// adapter; tests use an in-memory double.
type Transport interface {
	Send(ctx context.Context, t protocol.MessageType, id string, payload any) error
	Connected() bool
}

// Options configures a Core.
type Options struct {
	Node       string
	Name       string
	GatewayURL string
	Registry   *registry.Registry
	Policy     *allowlist.Engine
	Audit      *audit.Log
	Jobs       *jobs.Manager
	// Templates holds the commands behind kind=job tools. Nil refuses every job.
	Templates *jobs.Templates
	// Workspaces maps the names the gateway may use to folders on this machine, and
	// Excluded lists what stays out of reach inside them. SetFolders replaces both.
	Workspaces map[string]string
	Excluded   []string
	// NeutralDir is where a command that needs no workspace runs.
	NeutralDir string
	// ControlPort and Private are what a sandboxed job must never reach: this
	// node's local page and its own files.
	ControlPort int
	Private     []string
	// ToolKey returns the credential the owner stored for a tool, as the
	// environment variable to put it in and its value.
	ToolKey func(tool string) (name, value string, ok bool)
	// OwnLogin reports whether an agent signs in with the owner's own setup instead.
	OwnLogin func(tool string) bool
	Logger   *slog.Logger
	// BootID identifies this daemon run, so the gateway can tell that jobs from an
	// earlier one are gone.
	BootID string
	// Paired reports whether the node trusts a gateway at startup.
	Paired bool
	// MaxCallTimeout caps a tool.call's declared timeout.
	MaxCallTimeout time.Duration
	// ApprovalTTL is how long a request waits for the owner.
	ApprovalTTL time.Duration
	// HeartbeatInterval is the node's configured cadence, reported in the
	// snapshot so `scctl status` and the shell do not have to guess it.
	HeartbeatInterval time.Duration
	// Now is injectable for tests.
	Now func() time.Time
}

// Core is the engine.
type Core struct {
	opts  Options
	reg   *registry.Registry
	pol   *allowlist.Engine
	aud   *audit.Log
	jb    *jobs.Manager
	log   *slog.Logger
	now   func() time.Time
	start time.Time

	mu         sync.RWMutex
	workspaces map[string]string
	excluded   []string
	// folderRev changes with every SetFolders, so a job planned under the old
	// folders cannot start under the new ones.
	folderRev   int
	transport   Transport
	state       string
	lastError   string
	lastSend    string
	lastRecv    string
	lastHB      string
	approvals   map[string]*approval
	running     map[string]*runningJob
	activeCalls int

	// Jobs outlive the socket that submitted them, so they hang off the daemon's
	// lifetime rather than the inbound frame's context.
	jobCtx  context.Context
	jobStop context.CancelCauseFunc

	// annMu keeps offers in order: each replaces the last, so a stale one sent
	// second would undo the owner's latest change.
	annMu  sync.Mutex
	outMu  sync.Mutex
	outbox []outFrame
}

// outFrame is a frame the link could not take.
type outFrame struct {
	Type    protocol.MessageType
	Payload any
}

// toolRequest is a tool.call as received.
type toolRequest = protocol.ToolCallPayload

// New builds a Core. It does not start anything: Attach a transport, then feed
// envelopes through Handle.
func New(opts Options) (*Core, error) {
	if opts.Registry == nil || opts.Policy == nil {
		return nil, errors.New("core: registry and policy are required")
	}
	if opts.Jobs == nil {
		opts.Jobs = jobs.NewManager(opts.Node, 0)
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Now().UTC() }
	}
	if opts.MaxCallTimeout <= 0 {
		opts.MaxCallTimeout = 60 * time.Second
	}
	if opts.ApprovalTTL <= 0 {
		opts.ApprovalTTL = defaultApprovalTTL
	}
	if opts.BootID == "" {
		opts.BootID = "boot-" + protocol.RandomToken(8)
	}
	if opts.NeutralDir == "" {
		opts.NeutralDir = os.TempDir()
	}
	c := &Core{
		opts: opts, reg: opts.Registry, pol: opts.Policy, aud: opts.Audit, jb: opts.Jobs,
		log: opts.Logger, now: opts.Now, start: opts.Now(), state: StateUnpaired,
		approvals: map[string]*approval{}, running: map[string]*runningJob{},
		workspaces: opts.Workspaces, excluded: opts.Excluded,
	}
	if opts.Paired {
		c.state = StateDisconnected
	}
	c.jobCtx, c.jobStop = context.WithCancelCause(context.Background())
	return c, nil
}

// Attach installs the outbound transport. It is a reconnecting client, not one
// socket, so it stays attached across drops.
func (c *Core) Attach(t Transport, gatewayURL string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.transport = t
	c.opts.GatewayURL = gatewayURL
}

// State returns the current connection state.
func (c *Core) State() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.state
}

// BootID returns this daemon run's id.
func (c *Core) BootID() string { return c.opts.BootID }

func (c *Core) setState(state, reason string) {
	c.mu.Lock()
	c.state, c.lastError = state, reason
	c.mu.Unlock()
}

// NotePaired records that the node now trusts a gateway.
func (c *Core) NotePaired() {
	c.setState(StateDisconnected, "")
	c.record(audit.Entry{Action: audit.ActionPairResult, Outcome: audit.OutcomeOK, Detail: "paired with a gateway"})
}

// NoteUnpaired stops everything the old gateway started.
func (c *Core) NoteUnpaired() {
	c.Halt("the node was unpaired")
	c.setState(StateUnpaired, "")
	c.outMu.Lock()
	c.outbox = nil // results of one gateway's requests are not another's business
	c.outMu.Unlock()
	c.record(audit.Entry{Action: audit.ActionPairResult, Outcome: audit.OutcomeOK, Actor: "owner", Detail: "unpaired"})
}

// NoteRefused is called when the gateway withdraws or denies trust.
func (c *Core) NoteRefused(reason string) {
	c.Halt("the gateway no longer accepts this node")
	c.setState(StateRefused, reason)
	c.record(audit.Entry{Action: audit.ActionConnection, Outcome: audit.OutcomeBlocked, Detail: reason})
}

// NoteDisconnected is called when the socket drops. The SC stays up and retries.
// Jobs and requests waiting for the owner carry on: neither needs the gateway,
// and their outcome is delivered on the next connection.
func (c *Core) NoteDisconnected() {
	c.mu.Lock()
	if c.state == StateReady {
		c.state = StateDisconnected
	}
	c.mu.Unlock()
	c.record(audit.Entry{Action: audit.ActionConnection, Outcome: audit.OutcomeBlocked, Detail: "gateway link closed"})
}

// NoteError records a transport error for the status screen.
func (c *Core) NoteError(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		c.lastError = err.Error()
	}
}

// OnConnected is the post-login hook: say what this node offers, then deliver
// what the last connection could not.
func (c *Core) OnConnected(ctx context.Context) error {
	c.setState(StateReady, "")
	c.record(audit.Entry{Action: audit.ActionConnection, Outcome: audit.OutcomeOK, Detail: "logged in to the gateway"})
	if err := c.Announce(ctx); err != nil {
		return err
	}
	c.outMu.Lock()
	defer c.outMu.Unlock()
	c.drainLocked(ctx)
	return nil
}

// Offer returns the tools this node advertises: turned on by the owner, with the
// software present. Anything else is not mentioned at all.
func (c *Core) Offer() []map[string]any {
	out := []map[string]any{}
	for _, capability := range c.reg.List() {
		entry, _ := c.pol.AllowlistFor(capability.Name)
		if !entry.Enabled || capability.State != registry.StateEnabled || capability.Risk == registry.RiskDeny {
			continue
		}
		names := c.UsableIn(capability, c.WorkspaceNames(entry.Scopes))
		if capability.NeedsWorkspace && len(names) == 0 {
			continue
		}
		capability.Risk = c.offeredRisk(capability.Name, names)
		out = append(out, capability.Offer(names))
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["name"].(string) < out[j]["name"].(string) })
	return out
}

// offeredRisk tells the gateway whether the owner is asked, as the owner set it. A
// tool that asks in one folder is offered as asking, which is never a promise broken.
func (c *Core) offeredRisk(tool string, names []string) string {
	workspaces, _, _ := c.folders()
	places := []string{""}
	if len(names) > 0 {
		places = places[:0]
		for _, n := range names {
			places = append(places, workspaces[n])
		}
	}
	for _, p := range places {
		if c.pol.Asks(tool, p) {
			return registry.RiskAsk
		}
	}
	return registry.RiskAuto
}

// WorkspaceNames translates folders back to the names the owner gave them.
func (c *Core) WorkspaceNames(paths []string) []string {
	out := []string{}
	workspaces, _, _ := c.folders()
	for name, path := range workspaces {
		for _, p := range paths {
			if p == path {
				out = append(out, name)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

func offerHash(offer []map[string]any) string {
	raw, _ := json.Marshal(offer) // map keys are sorted, so this is stable
	return fmt.Sprintf("sha256:%x", sha256.Sum256(raw))
}

// Announce sends the current offer. Called at login and whenever it changes.
func (c *Core) Announce(ctx context.Context) error {
	c.annMu.Lock()
	defer c.annMu.Unlock()
	offer := c.Offer()
	return c.send(ctx, protocol.TypeCapabilityUpd, protocol.NewID(),
		protocol.CapabilityUpdatePayload{Hash: offerHash(offer), Capabilities: offer})
}

// Heartbeat emits the periodic health probe.
func (c *Core) Heartbeat(ctx context.Context) error {
	p := protocol.HeartbeatPayload{
		UptimeS: int64(c.now().Sub(c.start).Seconds()), State: "ready", ActiveCalls: c.ActiveCalls(),
	}
	if s, err := loadavg(); err == nil {
		p.Load1 = s
	}
	if s, err := freeMem(); err == nil {
		p.MemFreeBytes = int64(s)
	}
	if p.ActiveCalls > 0 {
		p.State = "busy"
	}
	if err := c.send(ctx, protocol.TypeHeartbeat, protocol.NewID(), p); err != nil {
		return err
	}
	c.mu.Lock()
	c.lastHB = c.now().UTC().Format(TimeLayout)
	c.mu.Unlock()
	return nil
}

// Handle is the inbound dispatch entry point: the only way a gateway frame
// reaches the engine. Three types exist, and none of them can change policy.
func (c *Core) Handle(ctx context.Context, env protocol.Envelope) error {
	c.mu.Lock()
	c.lastRecv = c.now().UTC().Format(TimeLayout)
	c.mu.Unlock()

	switch env.Type {
	case protocol.TypeToolCall:
		var p toolRequest
		if err := json.Unmarshal(env.Payload, &p); err != nil {
			return fmt.Errorf("core: decode tool.call: %w", err)
		}
		c.runCall(ctx, p, "")
		return nil
	case protocol.TypeJobSubmit:
		return c.handleJobSubmit(env)
	case protocol.TypeJobCancel:
		return c.handleJobCancel(env)
	default:
		c.record(audit.Entry{
			Action: audit.ActionConnection, Outcome: audit.OutcomeBlocked,
			Detail: "refused a frame a gateway may not send: " + string(env.Type),
		})
		return protocol.ErrInvalidEnvelope{Type: env.Type, Reason: "not a message a node accepts"}
	}
}

// lookup finds a capability and validates arguments, in the order that gives the
// caller the most useful answer.
func (c *Core) lookup(name, kind string, args map[string]any) (registry.Capability, error) {
	declared, ok := c.reg.Get(name)
	if !ok {
		return declared, fmt.Errorf("%w: this node has no tool named %q", registry.ErrNotFound, name)
	}
	if declared.Kind != kind {
		use := "tool.call"
		if declared.Kind == registry.KindJob {
			use = "job.submit"
		}
		return declared, fmt.Errorf("%w: %s is a %s; send it with %s", registry.ErrInvalidArgument, name, declared.Kind, use)
	}
	if err := c.reg.ValidateArgs(name, args); err != nil {
		return declared, fmt.Errorf("%w: %v", registry.ErrInvalidArgument, err)
	}
	return declared, nil
}

// location is where a request acts: the workspace root, and the exact resource
// policy is asked about.
type location struct {
	root, resource string
	// excluded are the paths under root that stay out of reach.
	excluded  []string
	folderRev int
}

// locate turns a workspace name into a folder on this machine.
func (c *Core) locate(declared registry.Capability, workspace string, args map[string]any) (location, error) {
	workspaces, excluded, rev := c.folders()
	if !declared.NeedsWorkspace {
		if workspace != "" {
			return location{}, fmt.Errorf("%w: %s does not take a workspace", registry.ErrInvalidArgument, declared.Name)
		}
		return location{folderRev: rev}, nil
	}
	if workspace == "" {
		return location{}, fmt.Errorf("%w: %s needs a workspace", registry.ErrInvalidArgument, declared.Name)
	}
	path, ok := workspaces[workspace]
	if !ok {
		return location{}, fmt.Errorf("%w: this node has no workspace named %q", registry.ErrNotFound, workspace)
	}
	root, err := filepath.EvalSymlinks(path)
	if err != nil {
		return location{}, fmt.Errorf("%w: the folder for workspace %q is missing on this node", registry.ErrNotFound, workspace)
	}
	if st, err := os.Stat(root); err != nil || !st.IsDir() {
		return location{}, fmt.Errorf("%w: workspace %q is not a folder on this node", registry.ErrNotFound, workspace)
	}
	out := hidden(root, excluded)
	if len(out) > 0 && !declared.KeepsOut {
		return location{}, fmt.Errorf("%w: %s cannot be kept out of the excluded parts of workspace %q",
			registry.ErrDisabled, declared.Name, workspace)
	}
	resource := root
	if rel, ok := args["path"].(string); ok {
		if filepath.IsAbs(rel) || rel == "~" || strings.HasPrefix(rel, "~/") {
			return location{}, fmt.Errorf("%w: path must be relative to the workspace", registry.ErrInvalidArgument)
		}
		resource = filepath.Join(root, rel)
		if !allowlist.Contains(root, resource) {
			return location{}, fmt.Errorf("%w: %s is outside the workspace", registry.ErrScopeViolation, rel)
		}
		if folders.InAny(out, resource) {
			return location{}, fmt.Errorf("%w: %s is excluded by this node's owner", registry.ErrScopeViolation, rel)
		}
	}
	return location{root: root, resource: resource, excluded: out, folderRev: rev}, nil
}

// runCall is the tool.call path: validate, locate, Evaluate, run, answer.
// approvalID is set when the owner has just approved this exact call.
func (c *Core) runCall(ctx context.Context, p toolRequest, approvalID string) {
	refuse := func(code, reason string) {
		c.record(audit.Entry{
			Action: audit.ActionDeny, Outcome: audit.OutcomeBlocked,
			Capability: p.Capability, Scope: p.Workspace, CallID: p.CallID, Detail: reason,
		})
		c.answer(p, nil, code, reason)
	}
	declared, err := c.lookup(p.Capability, registry.KindTool, p.Arguments)
	if err != nil {
		refuse(codeForError(err), err.Error())
		return
	}
	loc, err := c.locate(declared, p.Workspace, p.Arguments)
	if err != nil {
		refuse(codeForError(err), err.Error())
		return
	}
	decision := c.pol.Evaluate(allowlist.Request{
		Capability: p.Capability, Scope: loc.resource, CallID: p.CallID, Actor: "gateway", Approval: approvalID,
	})
	switch decision.Code {
	case allowlist.CodeAllow:
		c.invoke(ctx, p, loc, decision)
	case allowlist.CodeNeedsApproval:
		// Interim answer first: the owner may decide the moment the request is
		// visible, and the final result must come last.
		c.answer(p, nil, protocol.CodeNeedsApproval, decision.Reason)
		if err := c.park(&approval{
			Call: &p, Capability: p.Capability, Workspace: p.Workspace, Arguments: p.Arguments,
		}, decision.Reason); err != nil {
			refuse(protocol.CodeBusy, err.Error())
		}
	default:
		refuse(decision.Code, decision.Reason)
	}
}

// invoke runs the adapter and answers.
func (c *Core) invoke(ctx context.Context, p toolRequest, loc location, decision allowlist.Decision) {
	adapter, ok := c.reg.Adapter(p.Capability)
	if !ok {
		c.record(audit.Entry{
			Action: audit.ActionCapability, Outcome: audit.OutcomeError,
			Capability: p.Capability, CallID: p.CallID, Detail: "no adapter attached",
		})
		c.answer(p, nil, protocol.CodeInternal, p.Capability+" is not implemented in this build")
		return
	}
	timeout := c.opts.MaxCallTimeout
	if d := time.Duration(p.TimeoutMS) * time.Millisecond; d > 0 && d < timeout {
		timeout = d
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	c.mu.Lock()
	c.activeCalls++
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.activeCalls--
		c.mu.Unlock()
	}()

	entry := audit.Entry{
		Action: audit.ActionAllow, Outcome: audit.OutcomeOK,
		Capability: p.Capability, Scope: p.Workspace, CallID: p.CallID, Detail: decision.Reason,
	}
	if path, ok := p.Arguments["path"].(string); ok {
		entry.Fields = map[string]any{"path": path}
	}
	data, err := adapter.Invoke(ctx, registry.Context{Node: c.opts.Node, Call: p.CallID, Scope: loc.root, Excluded: loc.excluded}, p.Arguments)
	if err != nil {
		entry.Action, entry.Outcome, entry.Detail = audit.ActionCapability, audit.OutcomeBlocked, err.Error()
	}
	c.record(entry)
	if err != nil {
		c.answer(p, nil, codeForError(err), err.Error())
		return
	}
	c.answer(p, data, protocol.CodeOK, "")
}

// answer sends the tool.result for a call.
func (c *Core) answer(p toolRequest, data any, code, reason string) {
	c.sendState(protocol.TypeToolResult, protocol.ToolResultPayload{
		CallID: p.CallID, OK: code == protocol.CodeOK, Data: data, Code: code, Error: reason,
	})
}

// send writes a frame now, or fails.
func (c *Core) send(ctx context.Context, t protocol.MessageType, id string, payload any) error {
	c.mu.RLock()
	tp := c.transport
	c.mu.RUnlock()
	if tp == nil {
		return errors.New("core: not connected to the gateway")
	}
	if err := tp.Send(ctx, t, id, payload); err != nil {
		c.NoteError(err)
		return err
	}
	c.mu.Lock()
	c.lastSend = c.now().UTC().Format(TimeLayout)
	c.mu.Unlock()
	return nil
}

// sendState sends a frame the gateway must not miss, holding it for the next
// connection when the link is down. Order is kept, because a job that went
// submitted, running, completed must not arrive as anything else.
//
// The outbox needs no cap: a node that cannot reach the gateway cannot be handed
// new work, so it holds at most a few frames for each request already accepted.
func (c *Core) sendState(t protocol.MessageType, payload any) {
	c.outMu.Lock()
	defer c.outMu.Unlock()
	c.outbox = append(c.outbox, outFrame{Type: t, Payload: payload})
	c.drainLocked(context.Background())
}

func (c *Core) drainLocked(ctx context.Context) {
	for len(c.outbox) > 0 {
		if !c.connected() {
			return
		}
		f := c.outbox[0]
		if err := c.send(ctx, f.Type, protocol.NewID(), f.Payload); err != nil {
			if !c.connected() {
				return
			}
			// The link is fine, so this frame is what cannot be sent. Holding it
			// would block everything behind it.
			c.log.Error("dropping an undeliverable frame", "type", f.Type, "err", err)
		}
		c.outbox = c.outbox[1:]
	}
}

func (c *Core) connected() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.transport != nil && c.transport.Connected()
}

// record writes an audit entry. Audit failures are logged and surfaced to the
// caller, but never crash the daemon.
func (c *Core) record(e audit.Entry) error {
	if c.aud == nil {
		return nil
	}
	if err := c.aud.Record(e); err != nil {
		c.log.Error("audit record failed", "action", e.Action, "err", err)
		return err
	}
	return nil
}

// ActiveCalls returns in-flight calls and running jobs.
func (c *Core) ActiveCalls() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.activeCalls
}

// Snapshot is the whole local state, for the control surface and `scctl status`.
func (c *Core) Snapshot() map[string]any {
	offer := c.Offer()
	pending := c.PendingApprovals()
	connected := c.connected()
	c.mu.RLock()
	defer c.mu.RUnlock()
	auditPath := ""
	if c.aud != nil {
		auditPath = c.aud.Path()
	}
	return map[string]any{
		"node":                 c.opts.Node,
		"name":                 c.opts.Name,
		"version":              Version,
		"state":                c.state,
		"connected":            connected,
		"gateway_url":          c.opts.GatewayURL,
		"paired":               c.state != StateUnpaired,
		"boot_id":              c.opts.BootID,
		"uptime_s":             int64(c.now().Sub(c.start).Seconds()),
		"last_error":           c.lastError,
		"last_send":            c.lastSend,
		"last_recv":            c.lastRecv,
		"last_heartbeat":       c.lastHB,
		"tools_on":             len(offer),
		"capabilities_hash":    offerHash(offer),
		"active_calls":         c.activeCalls,
		"pending_approvals":    pending,
		"platform":             runtime.GOOS + "/" + runtime.GOARCH,
		"heartbeat_interval_s": int64(c.opts.HeartbeatInterval / time.Second),
		"audit_path":           auditPath,
		"policy":               c.pol.Summary(),
		"checked_at":           c.now().UTC().Format(TimeLayout),
	}
}

// codeForError maps an error onto a result code.
func codeForError(err error) string {
	switch {
	case errors.Is(err, registry.ErrScopeViolation):
		return protocol.CodeScopeViolation
	case errors.Is(err, registry.ErrInvalidArgument):
		return protocol.CodeInvalidArguments
	case errors.Is(err, registry.ErrNotFound):
		return protocol.CodeNotFound
	case errors.Is(err, registry.ErrDisabled):
		return protocol.CodeDisabled
	default:
		return protocol.CodeInternal
	}
}

// loadavg and freeMem are best-effort health facts. They are allowed to fail:
// a heartbeat without a load number is better than a missed heartbeat.
func loadavg() (float64, error) {
	raw, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return 0, errors.New("no loadavg")
	}
	var v float64
	if _, err := fmt.Sscanf(fields[0], "%f", &v); err != nil {
		return 0, err
	}
	return v, nil
}

func freeMem() (uint64, error) {
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "MemAvailable:") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				break
			}
			var kb uint64
			if _, err := fmt.Sscanf(fields[1], "%d", &kb); err != nil {
				break
			}
			return kb * 1024, nil
		}
	}
	return 0, errors.New("meminfo: no MemAvailable")
}
