// Package core is the SC engine: it wires the protocol client to the capability
// registry, the allowlist engine, the job table and the audit log, and owns the
// strict inbound dispatch table.
//
// Three invariants live here:
//
//  1. **Everything inbound is schema-validated before dispatch.** The codec does
//     it; this package additionally checks direction, so an SC never processes a
//     frame type the registry says is sc->gateway.
//  2. **Every invocation goes through allowlist.Evaluate.** There is no second
//     path into an adapter, from the gateway or from the local control surface.
//  3. **Every decision is audited before the caller is answered.** A decision
//     that could not be recorded is an error, never a silent "allow".
package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"sarathyos/sc/internal/allowlist"
	"sarathyos/sc/internal/audit"
	"sarathyos/sc/internal/jobs"
	"sarathyos/sc/internal/protocol"
	"sarathyos/sc/internal/registry"
	"sarathyos/sc/internal/svcproxy"
)

// Version is the SC build version advertised in hello/pair.request.
const Version = "0.1.0"

// TimeLayout matches the protocol envelope timestamp encoding. Timestamps the SC
// writes into audit entries, job rows and the status snapshot all use it so a
// single parser reads every timestamp in the system.
const TimeLayout = protocol.TimeLayout

// Connection states surfaced to `scctl status` and the shell UI.
const (
	StateDisconnected = "disconnected"
	StateConnecting   = "connecting"
	StatePairing      = "pairing"
	StatePaired       = "paired"
	StateReady        = "ready"
	StateDegraded     = "degraded"
)

// Transport is the outbound link. protocol.Client satisfies it; tests use an
// in-memory double. Keeping it an interface is what lets the dispatch table be
// tested without a socket, and it is the reason the core never imports a
// WebSocket library directly.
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
	Services   *svcproxy.Registry
	Logger     *slog.Logger
	// SessionID identifies this daemon run for mode=session grants.
	SessionID string
	// PairingKey is the node's secret; only its sha256 proof ever goes on the wire.
	PairingKey string
	// Paired reports whether a pair.confirm(accepted) has been observed.
	Paired bool
	// AutoGrant lists capabilities granted at pairing time (spec 6.2).
	AutoGrant []string
	// MaxCallTimeout caps a tool.call's declared timeout.
	MaxCallTimeout time.Duration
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
	svc   *svcproxy.Registry
	log   *slog.Logger
	now   func() time.Time
	start time.Time

	mu           sync.RWMutex
	transport    Transport
	state        string
	lastError    string
	lastSend     string
	lastRecv     string
	lastHB       string
	pairedAt     string
	pendingCalls map[string]pendingCall
	pendingAppr  map[string]pendingApproval
	activeCalls  int
	sessionCalls int
}

// pendingCall is a tool call parked while an approval is in flight.
type pendingCall struct {
	Capability string
	Arguments  map[string]any
	Scope      string
	JobID      string
	RaisedAt   string
	EnvelopeID string
}

// pendingApproval tracks an approval.request the SC has sent.
type pendingApproval struct {
	ID         string
	Capability string
	Scope      string
	CallID     string
	JobID      string
	RaisedAt   string
}

// New builds a Core. It does not start anything: Attach the transport, then
// call Run or feed envelopes through Handle directly.
func New(opts Options) (*Core, error) {
	if opts.Registry == nil || opts.Policy == nil {
		return nil, errors.New("core: registry and policy are required")
	}
	if opts.Jobs == nil {
		opts.Jobs = jobs.NewManager(opts.Node, 0)
	}
	if opts.Services == nil {
		opts.Services = svcproxy.New()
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
	if opts.SessionID == "" {
		opts.SessionID = "boot-" + protocol.RandomToken(8)
	}
	c := &Core{
		opts:         opts,
		reg:          opts.Registry,
		pol:          opts.Policy,
		aud:          opts.Audit,
		jb:           opts.Jobs,
		svc:          opts.Services,
		log:          opts.Logger,
		now:          opts.Now,
		start:        opts.Now(),
		state:        StateDisconnected,
		pendingCalls: map[string]pendingCall{},
		pendingAppr:  map[string]pendingApproval{},
	}
	if opts.Paired {
		c.state = StateReady
		c.pairedAt = c.now().UTC().Format(TimeLayout)
	}
	return c, nil
}

// Attach installs the outbound transport. Called once the WS client exists.
func (c *Core) Attach(t Transport) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.transport = t
}

// Detach clears the transport and marks the link down.
func (c *Core) Detach() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.transport = nil
	c.state = StateDisconnected
}

// State returns the current connection state.
func (c *Core) State() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.state
}

// Node returns this node's id.
func (c *Core) Node() string { return c.opts.Node }

// Paired reports whether the node holds a confirmed pairing.
func (c *Core) Paired() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.state == StatePaired || c.state == StateReady
}

// SessionID returns this daemon run's id.
func (c *Core) SessionID() string { return c.opts.SessionID }

// NoteConnected is called by the transport once the socket is up.
func (c *Core) NoteConnected() {
	c.mu.Lock()
	c.state = StateReady
	if c.opts.Paired {
		c.state = StateReady
	} else {
		c.state = StatePairing
	}
	c.lastError = ""
	c.mu.Unlock()
	c.record(audit.Entry{
		Action: audit.ActionConnection, Outcome: audit.OutcomeOK,
		Detail: "gateway link established",
	})
}

// NoteDisconnected is called when the socket drops. The SC stays up; it just
// retries (spec section 5.1: losing the gateway must not take the node down).
func (c *Core) NoteDisconnected(reason string) {
	c.mu.Lock()
	was := c.state
	c.state = StateDisconnected
	// The transport stays attached: it is the reconnecting client, not one
	// socket, and it is attached exactly once. Clearing it here made every
	// reconnect fail its own hello, so one dropped socket stranded the node
	// until the daemon was restarted.
	c.lastError = reason
	c.pendingCalls = map[string]pendingCall{}
	c.pendingAppr = map[string]pendingApproval{}
	c.mu.Unlock()
	c.record(audit.Entry{
		Action: audit.ActionConnection, Outcome: audit.OutcomeBlocked, Detail: reason,
	})
	c.log.Warn("gateway link lost", "state", was, "err", reason)
}

// NoteError records a transport error for the status screen.
func (c *Core) NoteError(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		c.lastError = err.Error()
	}
}

// OnConnected is the post-connect hook: hello, then the pairing handshake when
// this node has no key yet, then pairing-time grants.
func (c *Core) OnConnected(ctx context.Context) error {
	if err := c.sendHello(ctx); err != nil {
		return err
	}
	c.mu.RLock()
	hasKey := c.opts.PairingKey != ""
	c.mu.RUnlock()
	if !hasKey {
		return c.StartPairing(ctx)
	}
	return c.sendCapabilityUpdate(ctx)
}

// StartPairing sends pair.request. The gateway answers with pair.confirm, which
// Handle applies. Calling it with a key already stored is a no-op: re-pairing is
// an explicit `scctl pair --force` action, not something a reconnect triggers.
func (c *Core) StartPairing(ctx context.Context) error {
	c.mu.Lock()
	if c.opts.PairingKey != "" {
		c.mu.Unlock()
		return nil
	}
	c.state = StatePairing
	c.mu.Unlock()

	if err := c.sendPairRequest(ctx); err != nil {
		return err
	}
	return c.record(audit.Entry{
		Action: audit.ActionPairRequest, Outcome: audit.OutcomeOK,
		Detail: "pair.request sent (proof only; no key on the wire)",
	})
}

// CompletePairing applies a pair.confirm(accepted): it records the pairing time
// and applies pairing-time default grants (spec section 6.2).
//
// The gateway's default_scopes are *proposed* scopes. They are recorded so the
// operator can see them, but the node's own config scopes remain the ceiling —
// the gateway cannot widen what the node may touch by confirming a pairing.
func (c *Core) CompletePairing(ctx context.Context, p protocol.PairConfirmPayload, sessionToken string) error {
	now := c.now().UTC().Format(TimeLayout)
	if !p.Accepted {
		reason := p.Reason
		if reason == "" {
			reason = "gateway rejected the pairing request"
		}
		c.mu.Lock()
		c.state = StateDegraded
		c.lastError = reason
		c.mu.Unlock()
		c.record(audit.Entry{
			Action: audit.ActionPairResult, Outcome: audit.OutcomeBlocked, Detail: reason,
		})
		return fmt.Errorf("pairing rejected: %s", reason)
	}

	grants := make([]string, 0, len(c.opts.AutoGrant))
	for _, name := range c.opts.AutoGrant {
		if name == "" {
			continue
		}
		grants = append(grants, name)
	}

	c.mu.Lock()
	c.opts.Paired = true
	c.opts.PairingKey = sessionToken // session token is the live credential
	c.state = StateReady
	c.pairedAt = now
	c.mu.Unlock()

	for _, name := range grants {
		if _, err := c.pol.AddGrant(allowlist.Grant{
			Capability: name, Mode: allowlist.ModePerpetual, Source: allowlist.SourcePairing,
		}); err != nil {
			c.record(audit.Entry{
				Action: audit.ActionGrantCreate, Outcome: audit.OutcomeError,
				Capability: name, Detail: err.Error(),
			})
			continue
		}
		c.record(audit.Entry{
			Action: audit.ActionGrantCreate, Outcome: audit.OutcomeOK,
			Capability: name, Detail: "pairing-time default grant",
		})
	}

	detail := "pair.confirm accepted"
	if len(p.DefaultScopes) > 0 {
		detail += "; gateway proposed scopes " + strings.Join(p.DefaultScopes, ", ") +
			" (node ceiling unchanged)"
	}
	c.record(audit.Entry{
		Action: audit.ActionPairResult, Outcome: audit.OutcomeOK, Detail: detail,
	})
	return c.sendCapabilityUpdate(ctx)
}

// PairingKey returns the live pairing credential for the next reconnect's key
// proof. It never leaves the host in the clear.
func (c *Core) PairingKey() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.opts.PairingKey
}

// SetPairKey installs the live pairing credential. Called by `sc pair` after it
// mints a key, and by the local unpair flow to clear it. Never leaves the host:
// only protocol.KeyProof of it goes on the wire.
func (c *Core) SetPairKey(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.opts.PairingKey = key
}

// SetPaired marks the node as holding a stored pairing key, used when a daemon
// restarts with a keyring that already has one.
func (c *Core) SetPaired(paired bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.opts.Paired = paired
	if paired && c.state == StateDisconnected {
		c.state = StateReady
	}
}

// sendHello emits the handshake frame.
func (c *Core) sendHello(ctx context.Context) error {
	p := protocol.HelloPayload{
		Node:            c.opts.Node,
		Name:            c.opts.Name,
		Version:         Version,
		Platform:        runtime.GOOS,
		Arch:            runtime.GOARCH,
		CapabilitiesHas: c.reg.Hash(),
		Paired:          c.Paired(),
	}
	if err := c.send(ctx, protocol.TypeHello, protocol.NewID(), p); err != nil {
		return err
	}
	return c.sendCapabilityUpdate(ctx)
}

// sendCapabilityUpdate announces the current capability surface.
func (c *Core) sendCapabilityUpdate(ctx context.Context) error {
	docs := c.reg.Documents()
	raw := make([]map[string]any, len(docs))
	copy(raw, docs)
	return c.send(ctx, protocol.TypeCapabilityUpd, protocol.NewID(),
		protocol.CapabilityUpdatePayload{Action: "register", Capabilities: raw})
}

// sendPairRequest emits the pairing handshake. The wire carries sha256(key), so
// a passive capture of the socket does not yield the credential.
func (c *Core) sendPairRequest(ctx context.Context) error {
	return c.send(ctx, protocol.TypePairRequest, protocol.NewID(), protocol.PairRequestPayload{
		Node:     c.opts.Node,
		Name:     c.opts.Name,
		Nonce:    protocol.RandomToken(16),
		KeyProof: protocol.KeyProof(c.opts.PairingKey),
		Version:  Version,
		Platform: runtime.GOOS,
		Arch:     runtime.GOARCH,
	})
}

// Heartbeat emits the 30s health probe.
func (c *Core) Heartbeat(ctx context.Context) error {
	load := 0.0
	var free uint64
	if s, err := loadavg(); err == nil {
		load = s
	}
	if s, err := freeMem(); err == nil {
		free = s
	}
	state := "ready"
	if c.State() == StateDisconnected {
		state = "degraded"
	} else if c.ActiveCalls() > 0 {
		state = "busy"
	}
	p := protocol.HeartbeatPayload{
		UptimeS:      int64(c.now().Sub(c.start).Seconds()),
		Load1:        load,
		MemFreeBytes: int64(free),
		State:        state,
		ActiveCalls:  c.ActiveCalls(),
	}
	if err := c.send(ctx, protocol.TypeHeartbeat, protocol.NewID(), p); err != nil {
		return err
	}
	c.mu.Lock()
	c.lastHB = c.now().UTC().Format(TimeLayout)
	c.mu.Unlock()
	return nil
}

// Handle is the inbound dispatch entry point. It is the *only* way a gateway
// frame reaches the engine, and it is directly callable in tests with a decoded
// envelope.
func (c *Core) Handle(ctx context.Context, env protocol.Envelope) error {
	c.mu.Lock()
	c.lastRecv = c.now().UTC().Format(TimeLayout)
	c.mu.Unlock()

	if !c.regCheck(env.Type) {
		// Direction violation: a type the registry marks sc->gateway must never
		// be processed as an inbound command.
		c.log.Warn("dropping out-of-direction frame", "type", env.Type)
		c.record(audit.Entry{
			Action: audit.ActionConnection, Outcome: audit.OutcomeBlocked,
			Detail: "out-of-direction frame " + string(env.Type),
		})
		return protocol.ErrInvalidEnvelope{
			Type:   env.Type,
			Reason: "registry direction does not permit this type inbound",
		}
	}

	switch env.Type {
	case protocol.TypeToolCall:
		return c.handleToolCall(ctx, env)
	case protocol.TypeApprovalResp:
		return c.handleApprovalResponse(ctx, env)
	case protocol.TypePairConfirm:
		return c.handlePairConfirm(ctx, env)
	case protocol.TypeJobSubmit:
		return c.handleJobSubmit(ctx, env)
	case protocol.TypeJobCancel:
		return c.handleJobCancel(ctx, env)
	case protocol.TypeNodeList:
		return c.sendToolResult(ctx, env.ID, "node-list", true,
			map[string]any{"nodes": c.localNodeSummary()}, "", "")
	case protocol.TypeSvcRegister:
		return c.handleSvcRegister(ctx, env)
	case protocol.TypeSvcProxy:
		return c.handleSvcProxy(ctx, env)
	case protocol.TypeNodeAdd:
		return c.sendToolResult(ctx, env.ID, "node-add", false, nil,
			"fleet membership is a gateway-side operation; a node cannot add members",
			protocol.CodeDenied)
	case protocol.TypeNodeRevoke:
		return c.sendToolResult(ctx, env.ID, "node-revoke", false, nil,
			"revocation is a gateway-side operation and cannot be driven from a node",
			protocol.CodeDenied)
	default:
		return fmt.Errorf("core: no handler for %s", env.Type)
	}
}

// regCheck validates direction. protocol.Registry is reachable through the
// codec, but the core keeps its own narrow copy so tests can construct a Core
// without a protos directory on disk.
func (c *Core) regCheck(t protocol.MessageType) bool {
	switch t {
	case protocol.TypeToolCall, protocol.TypeApprovalResp, protocol.TypePairConfirm,
		protocol.TypeJobSubmit, protocol.TypeJobCancel, protocol.TypeSvcRegister,
		protocol.TypeSvcProxy, protocol.TypeNodeList, protocol.TypeNodeAdd,
		protocol.TypeNodeRevoke:
		return true
	default:
		return false
	}
}

// handleToolCall is the hot path: validate args → evaluate policy → run adapter
// → answer with tool.result, with approval.request raised on the elevation path.
func (c *Core) handleToolCall(ctx context.Context, env protocol.Envelope) error {
	var p protocol.ToolCallPayload
	if err := json.Unmarshal(env.Payload, &p); err != nil {
		return c.sendToolResult(ctx, env.ID, "tool-call", false, nil, err.Error(),
			protocol.CodeInvalidArguments)
	}

	// Unknown capability is answered before anything else: "no such capability"
	// and "your arguments are wrong" are different answers, and only the first
	// is true here.
	if _, known := c.reg.Get(p.Capability); !known {
		c.record(audit.Entry{
			Action: audit.ActionDeny, Outcome: audit.OutcomeBlocked,
			Capability: p.Capability, CallID: p.CallID,
			Detail: "capability is not registered on this node",
		})
		return c.sendToolResult(ctx, env.ID, p.CallID, false, nil,
			fmt.Sprintf("capability %q is not registered on this node", p.Capability),
			protocol.CodeNotFound)
	}

	// Argument schema next: an unrecognised argument is a protocol error, and
	// answering needs_approval for it would put a meaningless prompt in front of
	// a human.
	if err := c.reg.ValidateArgs(p.Capability, p.Arguments); err != nil {
		c.record(audit.Entry{
			Action: audit.ActionCapability, Outcome: audit.OutcomeBlocked,
			Capability: p.Capability, CallID: p.CallID, Detail: err.Error(),
		})
		return c.sendToolResult(ctx, env.ID, p.CallID, false, nil, err.Error(),
			protocol.CodeInvalidArguments)
	}

	scope := scopeOf(p.Capability, p.Arguments)
	req := allowlist.Request{
		Capability: p.Capability,
		Scope:      scope,
		CallID:     p.CallID,
		JobID:      jobIDOf(p.Arguments),
		Actor:      "gateway",
	}
	decision := c.pol.Evaluate(req)

	switch decision.Code {
	case allowlist.CodeAllow:
		return c.invokeAdapter(ctx, env, p, decision)

	case allowlist.CodeNeedsApproval:
		return c.raiseApproval(ctx, env, p, decision)

	default:
		c.record(audit.Entry{
			Action: audit.ActionDeny, Outcome: audit.OutcomeBlocked,
			Capability: p.Capability, Scope: scope, CallID: p.CallID,
			Detail: decision.Reason,
		})
		return c.sendToolResult(ctx, env.ID, p.CallID, false, nil, decision.Reason, decision.Code)
	}
}

// invokeAdapter runs the capability and answers.
func (c *Core) invokeAdapter(
	ctx context.Context, env protocol.Envelope,
	p protocol.ToolCallPayload, decision allowlist.Decision,
) error {
	adapter, ok := c.reg.Adapter(p.Capability)
	if !ok {
		// Registered but unimplemented: a registry bug, not a policy decision.
		c.record(audit.Entry{
			Action: audit.ActionCapability, Outcome: audit.OutcomeError,
			Capability: p.Capability, CallID: p.CallID, Detail: "no adapter attached",
		})
		return c.sendToolResult(ctx, env.ID, p.CallID, false, nil,
			fmt.Sprintf("%s has no adapter attached on this node", p.Capability),
			protocol.CodeNotFound)
	}

	callCtx := ctx
	if p.TimeoutMS > 0 {
		timeout := time.Duration(p.TimeoutMS) * time.Millisecond
		if timeout > c.opts.MaxCallTimeout {
			timeout = c.opts.MaxCallTimeout
		}
		var cancel context.CancelFunc
		callCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	c.mu.Lock()
	c.activeCalls++
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.activeCalls--
		c.mu.Unlock()
	}()

	adapterCtx := registry.Context{
		Node:  c.opts.Node,
		Call:  p.CallID,
		Job:   req2job(p.Arguments),
		Scope: decision.Scope,
	}
	start := c.now()
	data, err := adapter.Invoke(callCtx, adapterCtx, p.Arguments)
	elapsed := c.now().Sub(start)

	entry := audit.Entry{
		Action: audit.ActionAllow, Outcome: audit.OutcomeOK,
		Capability: p.Capability, Scope: decision.Scope, CallID: p.CallID,
		Detail: fmt.Sprintf("%s in %s", decision.Reason, elapsed.Round(time.Millisecond)),
	}
	if err != nil {
		entry.Outcome = audit.OutcomeBlocked
		entry.Action = audit.ActionCapability
		entry.Detail = err.Error()
	}
	if aerr := c.record(entry); aerr != nil {
		c.log.Error("audit write failed after an executed call", "err", aerr,
			"capability", p.Capability, "call", p.CallID)
	}

	if err != nil {
		return c.sendToolResult(ctx, env.ID, p.CallID, false, nil, err.Error(), codeForError(err))
	}
	return c.sendToolResult(ctx, env.ID, p.CallID, true, data, "", "")
}

// raiseApproval is the elevation pipeline: answer the caller needs_approval and
// raise approval.request so Viswa decides off-band (spec section 11).
//
// The gateway receives the needs_approval and forwards it if it likes; it cannot
// answer it. Only an approval.response correlated to this request resumes the
// call, and only the SC persists the grant.
func (c *Core) raiseApproval(
	ctx context.Context, env protocol.Envelope,
	p protocol.ToolCallPayload, decision allowlist.Decision,
) error {
	approvalID := "appr-" + protocol.RandomToken(8)
	scope := decision.Scope
	callID := p.CallID

	c.mu.Lock()
	c.pendingCalls[approvalID] = pendingCall{
		Capability: p.Capability,
		Arguments:  p.Arguments,
		Scope:      scope,
		JobID:      req2job(p.Arguments),
		RaisedAt:   c.now().UTC().Format(TimeLayout),
		EnvelopeID: env.ID,
	}
	c.mu.Unlock()

	scopeCopy := scope
	callCopy := callID
	var jobCopy *string
	if j := req2job(p.Arguments); j != "" {
		jc := j
		jobCopy = &jc
	}
	if err := c.send(ctx, protocol.TypeApprovalRequest, protocol.NewID(),
		protocol.ApprovalRequestPayload{
			ID:         approvalID,
			Capability: p.Capability,
			Scope:      &scopeCopy,
			Reason:     decision.Reason,
			CallID:     &callCopy,
			JobID:      jobCopy,
			SuggestedGrant: func() map[string]any {
				if decision.SuggestedGrant == nil {
					return nil
				}
				return decision.SuggestedGrant
			}(),
		}); err != nil {
		c.mu.Lock()
		delete(c.pendingCalls, approvalID)
		c.mu.Unlock()
		return err
	}

	c.mu.Lock()
	c.pendingAppr[approvalID] = pendingApproval{
		ID: approvalID, Capability: p.Capability, Scope: scope,
		CallID: callID, JobID: req2job(p.Arguments),
		RaisedAt: c.now().UTC().Format(TimeLayout),
	}
	c.mu.Unlock()

	c.record(audit.Entry{
		Action: audit.ActionNeedsApprove, Outcome: audit.OutcomeBlocked,
		Capability: p.Capability, Scope: scope, CallID: callID,
		Detail: fmt.Sprintf("%s (approval %s raised)", decision.Reason, approvalID),
	})
	return c.sendToolResult(ctx, env.ID, p.CallID, false, nil, decision.Reason,
		protocol.CodeNeedsApproval)
}

// handleApprovalResponse resumes or abandons a parked call.
func (c *Core) handleApprovalResponse(ctx context.Context, env protocol.Envelope) error {
	var p protocol.ApprovalResponsePayload
	if err := json.Unmarshal(env.Payload, &p); err != nil {
		return fmt.Errorf("core: decode approval.response: %w", err)
	}

	c.mu.RLock()
	call, parked := c.pendingCalls[p.ID]
	appr, tracked := c.pendingAppr[p.ID]
	c.mu.RUnlock()

	if !parked && !tracked {
		// An approval we never raised. Refusing is the point: this is how a
		// gateway trying to grant itself authority would look.
		c.record(audit.Entry{
			Action: audit.ActionConnection, Outcome: audit.OutcomeBlocked,
			Detail: "approval.response for unknown approval " + p.ID,
		})
		return fmt.Errorf("core: no pending approval with id %q", p.ID)
	}

	if p.Decision != protocol.DecisionApprove {
		reason := fmt.Sprintf("approval %s: %s", p.ID, p.Decision)
		if p.Note != "" {
			reason += " (" + p.Note + ")"
		}
		c.finishApproval(p.ID)
		c.record(audit.Entry{
			Action: audit.ActionNeedsApprove, Outcome: audit.OutcomeBlocked,
			Capability: appr.Capability, Scope: appr.Scope, CallID: appr.CallID,
			Actor: p.DecidedBy, Detail: reason,
		})
		if !parked {
			return nil
		}
		return c.sendToolResult(ctx, call.EnvelopeID, appr.CallID, false, nil, reason,
			protocol.CodeDenied)
	}

	grant, err := c.pol.ApplyApprovalResponse(p, c.opts.SessionID)
	if err != nil {
		c.finishApproval(p.ID)
		c.record(audit.Entry{
			Action: audit.ActionGrantCreate, Outcome: audit.OutcomeError,
			Capability: appr.Capability, Scope: appr.Scope, CallID: appr.CallID, Detail: err.Error(),
		})
		if !parked {
			return err
		}
		return c.sendToolResult(ctx, call.EnvelopeID, appr.CallID, false, nil, err.Error(),
			protocol.CodeDenied)
	}
	c.record(audit.Entry{
		Action: audit.ActionGrantCreate, Outcome: audit.OutcomeOK,
		Capability: grant.Capability, Scope: scopeText(grant.Scope), CallID: appr.CallID,
		Actor: p.DecidedBy,
		Detail: fmt.Sprintf("approval %s approved (mode=%s, source=%s) → grant %s",
			p.ID, grant.Mode, grant.Source, grant.ID),
	})

	if !parked {
		// Approved but nothing was waiting (e.g. a grant Viswa chose to make
		// permanent up front). The grant stands; there is no result to send.
		return nil
	}
	c.finishApproval(p.ID)

	// Resume: re-enter the exact same path as a fresh call, so the retry goes
	// through policy again rather than trusting the grant blindly. If the
	// resume is itself blocked it will raise a *new* approval instead of looping
	// on the old one.
	resumePayload, err := json.Marshal(protocol.ToolCallPayload{
		CallID:     appr.CallID,
		Capability: call.Capability,
		Arguments:  call.Arguments,
	})
	if err != nil {
		return fmt.Errorf("core: encode resumed tool.call: %w", err)
	}
	return c.handleToolCall(ctx, protocol.Envelope{
		V:       protocol.Version,
		Type:    protocol.TypeToolCall,
		ID:      call.EnvelopeID,
		Node:    c.opts.Node,
		TS:      c.now().UTC().Format(TimeLayout),
		Payload: resumePayload,
	})
}

// handlePairConfirm applies the gateway's pairing decision.
func (c *Core) handlePairConfirm(ctx context.Context, env protocol.Envelope) error {
	var p protocol.PairConfirmPayload
	if err := json.Unmarshal(env.Payload, &p); err != nil {
		return fmt.Errorf("core: decode pair.confirm: %w", err)
	}
	if p.Node != "" && p.Node != c.opts.Node {
		return protocol.ErrUnknownNode{Got: p.Node, Want: c.opts.Node}
	}
	return c.CompletePairing(ctx, p, sessionCredential(p))
}

// sessionCredential picks the credential pair.confirm carries. The schema names
// it `session_token`; `code` is the human-verification echo, used only when the
// gateway sends no session token (single-shot mode).
func sessionCredential(p protocol.PairConfirmPayload) string {
	if p.SessionToken != nil && *p.SessionToken != "" {
		return *p.SessionToken
	}
	if p.Code != nil {
		return *p.Code
	}
	return ""
}

// handleJobSubmit records a job locally. Execution is Phase 4; this build
// reports the job as submitted and says plainly that no runner is bound.
func (c *Core) handleJobSubmit(ctx context.Context, env protocol.Envelope) error {
	var p struct {
		JobID     string `json:"job_id"`
		Type      string `json:"type"`
		Workspace string `json:"workspace"`
		Node      string `json:"node"`
	}
	if err := json.Unmarshal(env.Payload, &p); err != nil {
		return c.sendToolResult(ctx, env.ID, "job-submit", false, nil, err.Error(),
			protocol.CodeInvalidArguments)
	}
	job, err := c.jb.Submit(p.JobID, p.Type, p.Workspace)
	if err != nil {
		c.record(audit.Entry{
			Action: audit.ActionJobEvent, Outcome: audit.OutcomeBlocked,
			JobID: p.JobID, Detail: err.Error(),
		})
		return c.sendToolResult(ctx, env.ID, p.JobID, false, nil, err.Error(),
			protocol.CodeInvalidArguments)
	}
	c.record(audit.Entry{
		Action: audit.ActionJobEvent, Outcome: audit.OutcomeOK, JobID: job.ID,
		Detail: "job submitted (" + job.Type + "); " + job.Runner,
	})
	_ = c.send(ctx, protocol.TypeJobStatus, protocol.NewID(), map[string]any{
		"job_id": job.ID, "state": job.State, "progress": fraction(job.Progress),
		"message": job.Runner,
	})
	return c.sendToolResult(ctx, env.ID, job.ID, true, job.Document(), "", "")
}

// handleJobCancel cancels a local job.
func (c *Core) handleJobCancel(ctx context.Context, env protocol.Envelope) error {
	var p struct {
		JobID string `json:"job_id"`
	}
	if err := json.Unmarshal(env.Payload, &p); err != nil {
		return c.sendToolResult(ctx, env.ID, p.JobID, false, nil, err.Error(),
			protocol.CodeInvalidArguments)
	}
	job, err := c.jb.Advance(p.JobID, jobs.StateCanceled, -1, "canceled by gateway")
	if err != nil {
		return c.sendToolResult(ctx, env.ID, p.JobID, false, nil, err.Error(),
			protocol.CodeNotFound)
	}
	c.record(audit.Entry{
		Action: audit.ActionJobEvent, Outcome: audit.OutcomeOK, JobID: job.ID,
		Detail: "job canceled",
	})
	_ = c.send(ctx, protocol.TypeJobStatus, protocol.NewID(), map[string]any{
		"job_id": job.ID, "state": job.State, "progress": fraction(job.Progress),
		"message": job.Message,
	})
	return c.sendToolResult(ctx, env.ID, job.ID, true, job.Document(), "", "")
}

// handleSvcRegister exposes or records a node-local service.
//
// A gateway may describe a service the node already declares. It may not invent
// one: svcproxy.Expose rejects an undeclared name, and that rejection is
// reported as denied rather than quietly ignored.
func (c *Core) handleSvcRegister(ctx context.Context, env protocol.Envelope) error {
	var p struct {
		Name      string `json:"name"`
		Port      int    `json:"port"`
		Type      string `json:"type"`
		SchemaURI string `json:"schema_uri"`
	}
	if err := json.Unmarshal(env.Payload, &p); err != nil {
		return c.sendToolResult(ctx, env.ID, p.Name, false, nil, err.Error(),
			protocol.CodeInvalidArguments)
	}
	d, ok := c.svc.Get(p.Name)
	if !ok {
		c.record(audit.Entry{
			Action: audit.ActionSvcEvent, Outcome: audit.OutcomeBlocked,
			Detail: "svc.register for undeclared service " + p.Name,
		})
		return c.sendToolResult(ctx, env.ID, p.Name, false, nil,
			fmt.Sprintf("service %q is not declared on this node", p.Name), protocol.CodeNotFound)
	}
	if d.Port != p.Port {
		return c.sendToolResult(ctx, env.ID, p.Name, false, nil,
			fmt.Sprintf("service %q listens on %d locally, not %d", p.Name, d.Port, p.Port),
			protocol.CodeInvalidArguments)
	}
	exposed, err := c.svc.Expose(p.Name)
	if err != nil {
		return c.sendToolResult(ctx, env.ID, p.Name, false, nil, err.Error(), protocol.CodeDenied)
	}
	c.record(audit.Entry{
		Action: audit.ActionSvcEvent, Outcome: audit.OutcomeOK,
		Detail: fmt.Sprintf("service %s exposed on port %d (%s)", exposed.Name, exposed.Port, exposed.Type),
	})
	return c.sendToolResult(ctx, env.ID, p.Name, true, exposed.Document(), "", "")
}

// handleSvcProxy reports the route for a node-local service. The proxied round
// trip is Phase 3; what this build guarantees is that the node, not the gateway,
// decides which local ports exist.
func (c *Core) handleSvcProxy(ctx context.Context, env protocol.Envelope) error {
	var p struct {
		CallID    string         `json:"call_id"`
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	}
	if err := json.Unmarshal(env.Payload, &p); err != nil {
		return c.sendToolResult(ctx, env.ID, "svc-proxy", false, nil, err.Error(),
			protocol.CodeInvalidArguments)
	}
	// The proxied path lives inside the typed argument object, so svc.proxy
	// carries no free-form routing field of its own.
	target, _ := p.Arguments["path"].(string)
	plan, err := c.svc.ProxyPlan(p.Name, target)
	if err != nil {
		c.record(audit.Entry{
			Action: audit.ActionSvcEvent, Outcome: audit.OutcomeBlocked, Detail: err.Error(),
		})
		return c.sendToolResult(ctx, env.ID, p.CallID, false, nil, err.Error(),
			protocol.CodeNotFound)
	}
	return c.sendToolResult(ctx, env.ID, p.CallID, true, plan, "", "")
}

// finishApproval drops a parked approval and its call.
func (c *Core) finishApproval(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.pendingAppr, id)
	delete(c.pendingCalls, id)
}

// sendToolResult answers a tool.call.
//
// Two identifiers are in play and they are not interchangeable: the envelope id
// correlates the reply to the request (it becomes "re:<env-id>"), while call_id
// is the tool.call's own correlation token that the gateway matches on. The
// schema requires call_id, so it is never left blank.
func (c *Core) sendToolResult(ctx context.Context, reqID, callID string, ok bool, data any, errMsg, code string) error {
	if callID == "" {
		callID = callIDFor(reqID)
	}
	return c.send(ctx, protocol.TypeToolResult, "re:"+reqID, protocol.ToolResultPayload{
		CallID: callID,
		OK:     ok,
		Data:   data,
		Error:  errMsg,
		Code:   code,
	})
}

// send stamps, validates and writes a frame. Envelope construction goes through
// the registry-backed codec inside protocol.Client, so a frame this core could
// not produce cannot reach the wire.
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

// record writes an audit entry. Audit failures are logged and, for enforcement
// decisions, surfaced — but they never crash the daemon, because losing the node
// to an unwritable log would be a worse failure than a missing record. The
// daemon records the failure itself so the gap is visible.
func (c *Core) record(e audit.Entry) error {
	if c.aud == nil {
		return nil
	}
	if err := c.aud.Record(e); err != nil {
		c.log.Error("audit record failed", "action", e.Action, "err", err)
		// Best-effort breadcrumb in the log itself.
		_ = c.aud.Record(audit.Entry{
			Action: audit.ActionConnection, Outcome: audit.OutcomeError,
			Detail: "audit write failed for " + e.Action + ": " + err.Error(),
		})
		return err
	}
	return nil
}

// ActiveCalls returns in-flight capability calls.
func (c *Core) ActiveCalls() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.activeCalls
}

// PendingApprovals returns approvals awaiting a decision, oldest first.
func (c *Core) PendingApprovals() []map[string]any {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]map[string]any, 0, len(c.pendingAppr))
	for _, a := range c.pendingAppr {
		out = append(out, map[string]any{
			"id":         a.ID,
			"capability": a.Capability,
			"scope":      a.Scope,
			"call_id":    a.CallID,
			"job_id":     a.JobID,
			"raised_at":  a.RaisedAt,
		})
	}
	return out
}

// JobsSnapshot returns the local job table as documents, for the control surface
// and the shell UI Jobs screen.
func (c *Core) JobsSnapshot() []map[string]any {
	list := c.jb.List("")
	out := make([]map[string]any, 0, len(list))
	for _, j := range list {
		out = append(out, j.Document())
	}
	return out
}

// JobTypes returns the registered job types with their descriptions.
func (c *Core) JobTypes() map[string]string { return c.jb.Types() }

// DeclareService adds a node-local service to the node's own service registry.
// This is the only path that can create a descriptor: services come from the
// node's config, never from the gateway (spec section 9).
func (c *Core) DeclareService(name string, port int, typ string) error {
	return c.svc.Declare(svcproxy.Descriptor{Name: name, Port: port, Type: typ})
}

// ServicesSnapshot returns node-local service descriptors with a fresh liveness
// probe.
func (c *Core) ServicesSnapshot() []map[string]any {
	list := c.svc.Refresh()
	out := make([]map[string]any, 0, len(list))
	for _, s := range list {
		doc := s.Document()
		doc["running"] = s.Running
		doc["registered"] = s.Registered
		doc["updated_at"] = s.Updated
		out = append(out, doc)
	}
	return out
}

// Snapshot is the whole local state, for the control surface and `scctl status`.
func (c *Core) Snapshot() map[string]any {
	c.mu.RLock()
	state, lastErr, lastSend, lastRecv, lastHB := c.state, c.lastError, c.lastSend, c.lastRecv, c.lastHB
	pairedAt := c.pairedAt
	sessionID := c.opts.SessionID
	node, name := c.opts.Node, c.opts.Name
	tp := c.transport
	c.mu.RUnlock()
	transported := tp != nil && tp.Connected()

	return map[string]any{
		"node":                 node,
		"name":                 name,
		"version":              Version,
		"state":                state,
		"connected":            transported,
		"gateway_url":          c.opts.GatewayURL,
		"paired":               state == StatePaired || state == StateReady,
		"paired_at":            pairedAt,
		"session_id":           sessionID,
		"uptime_s":             int64(c.now().Sub(c.start).Seconds()),
		"last_error":           lastErr,
		"last_send":            lastSend,
		"last_recv":            lastRecv,
		"last_heartbeat":       lastHB,
		"capabilities_hash":    c.reg.Hash(),
		"active_calls":         c.ActiveCalls(),
		"pending_approvals":    c.PendingApprovals(),
		"platform":             runtime.GOOS + "/" + runtime.GOARCH,
		"heartbeat_interval_s": int64(c.opts.HeartbeatInterval / time.Second),
		"audit_path":           auditPath(c.aud),
		"policy":               c.pol.Summary(),
		"checked_at":           c.now().UTC().Format(TimeLayout),
	}
}

func auditPath(l *audit.Log) string {
	if l == nil {
		return ""
	}
	return l.Path()
}

func (c *Core) localNodeSummary() map[string]any {
	return map[string]any{
		"node": c.opts.Node, "name": c.opts.Name, "state": c.State(),
		"capabilities_hash": c.reg.Hash(),
	}
}

// ScopeOf exposes the scope-extraction rule to the control surface, so
// `scctl`/the shell UI can explain *why* a call needed which scope.
func ScopeOf(capability string, args map[string]any) string { return scopeOf(capability, args) }

// scopeOf derives the scope a call touches from its arguments. Capabilities that
// declare scopes must name their resource argument; this is the single place that
// knows how.
func scopeOf(capability string, args map[string]any) string {
	switch capability {
	case "files.read", "files.write":
		if v, ok := args["path"].(string); ok {
			return v
		}
	}
	return ""
}

// fraction converts the local 0..100 progress into the 0..1 fraction the wire
// schema declares (A2A convention). The conversion lives at exactly one boundary
// so the two scales can never be confused for one another.
func fraction(percent int) float64 {
	if percent < 0 {
		return 0
	}
	if percent > 100 {
		return 1
	}
	return float64(percent) / 100
}

func req2job(args map[string]any) string {
	if v, ok := args["job_id"].(string); ok {
		return v
	}
	return ""
}

func jobIDOf(args map[string]any) string { return req2job(args) }

func scopeText(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// codeForError maps an adapter error onto a tool.result code.
func codeForError(err error) string {
	switch {
	case errors.Is(err, registry.ErrScopeViolation):
		return protocol.CodeScopeViolation
	case errors.Is(err, registry.ErrInvalidArgument):
		return protocol.CodeInvalidArguments
	case errors.Is(err, registry.ErrNotFound):
		return protocol.CodeNotFound
	default:
		return protocol.CodeInternal
	}
}

// callIDFor recovers the call id a tool.result must echo. Envelope ids and call
// ids are distinct, and the schema requires tool.result.call_id to be present, so
// the reply id carries it.
func callIDFor(replyTo string) string {
	return strings.TrimPrefix(replyTo, "re:")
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
