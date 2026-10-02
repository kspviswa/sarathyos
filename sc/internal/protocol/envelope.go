// Package protocol implements the Sarathy Clients wire protocol: the versioned
// envelope, the schema registry that validates every message, and the
// WebSocket client that dials OUT to the gateway.
//
// Per SARATHY_CLIENTS_SPEC.md section 5, the node never accepts inbound
// connections; it originates the TCP/TLS connection and the gateway is the
// only listener.
package protocol

import (
	"encoding/json"
	"fmt"
	"time"
)

// Version is the envelope version this build speaks (SARATHY_CLIENTS_SPEC.md
// section 5.2). Bumping it requires a schema change in protos/.
const Version = 1

// MessageType is the strict dispatch key (spec section 5.3). There is no
// free-form type: unknown types are dropped with an error reply.
type MessageType string

// Fleet / control.
const (
	TypeHello           MessageType = "hello"
	TypeHeartbeat       MessageType = "heartbeat"
	TypeCapabilityUpd   MessageType = "capability.update"
	TypeNodeList        MessageType = "node.list"
	TypeNodeAdd         MessageType = "node.add"
	TypeNodeRevoke      MessageType = "node.revoke"
	TypePairRequest     MessageType = "pair.request"
	TypePairConfirm     MessageType = "pair.confirm"
	TypeToolCall        MessageType = "tool.call"
	TypeToolResult      MessageType = "tool.result"
	TypeToolStream      MessageType = "tool.stream"
	TypeJobSubmit       MessageType = "job.submit"
	TypeJobStatus       MessageType = "job.status"
	TypeJobEvents       MessageType = "job.events"
	TypeJobCancel       MessageType = "job.cancel"
	TypeJobArtifact     MessageType = "job.artifact"
	TypeSvcRegister     MessageType = "svc.register"
	TypeSvcProxy        MessageType = "svc.proxy"
	TypeApprovalRequest MessageType = "approval.request"
	TypeApprovalResp    MessageType = "approval.response"
)

// Envelope is the wire frame. Field names match protos/envelope.schema.json.
type Envelope struct {
	V       int             `json:"v"`
	Type    MessageType     `json:"type"`
	ID      string          `json:"id"`
	Node    string          `json:"node"`
	TS      string          `json:"ts"`
	Payload json.RawMessage `json:"payload"`
}

// Time is the canonical envelope timestamp encoding: RFC3339 with second
// precision in UTC, matching JSON Schema's "date-time" format assertion.
const TimeLayout = time.RFC3339

// Now returns the canonical timestamp for "right now".
func Now() string { return time.Now().UTC().Format(TimeLayout) }

// Result codes carried by tool.result (protos/messages/tool.result...).
const (
	CodeOK                = ""
	CodeNeedsApproval     = "needs_approval"
	CodeDenied            = "denied"
	CodeNotFound          = "not_found"
	CodeDisabled          = "disabled"
	CodeScopeViolation    = "scope_violation"
	CodeInvalidArguments  = "invalid_arguments"
	CodeInternal          = "internal"
	CodeUnknownCapability = "not_found"
)

// Job states — the A2A state machine of spec section 5.4. Terminal states are
// owned by the gateway ledger; the SC only reports evidence.
const (
	JobSubmitted      = "submitted"
	JobRunning        = "running"
	JobInputRequired  = "input-required"
	JobCompleted      = "completed"
	JobFailed         = "failed"
	JobCanceled       = "canceled"
	JobStateSubmitted = JobSubmitted
	JobStateRunning   = JobRunning
	JobStateInput     = JobInputRequired
	JobStateCompleted = JobCompleted
	JobStateFailed    = JobFailed
	JobStateCanceled  = JobCanceled
)

// Payload structs for the message types this slice implements end to end.
// Fields map 1:1 onto the payload schemas; tags are part of the contract.

type HelloPayload struct {
	Node            string `json:"node"`
	Name            string `json:"name,omitempty"`
	Version         string `json:"version"`
	Platform        string `json:"platform,omitempty"`
	Arch            string `json:"arch,omitempty"`
	CapabilitiesHas string `json:"capabilities_hash"`
	Capabilities    []any  `json:"capabilities,omitempty"`
	Paired          bool   `json:"paired,omitempty"`
}

type HeartbeatPayload struct {
	UptimeS      int64   `json:"uptime_s"`
	Load1        float64 `json:"load1,omitempty"`
	MemFreeBytes int64   `json:"mem_free_bytes,omitempty"`
	State        string  `json:"state,omitempty"`
	ActiveCalls  int     `json:"active_calls,omitempty"`
}

type CapabilityUpdatePayload struct {
	Action       string           `json:"action"`
	Capabilities []map[string]any `json:"capabilities"`
}

type PairRequestPayload struct {
	Node     string `json:"node"`
	Name     string `json:"name,omitempty"`
	Nonce    string `json:"nonce"`
	KeyProof string `json:"key_proof"`
	Version  string `json:"version"`
	Platform string `json:"platform,omitempty"`
	Arch     string `json:"arch,omitempty"`
}

type PairConfirmPayload struct {
	Node          string   `json:"node"`
	Accepted      bool     `json:"accepted"`
	Reason        string   `json:"reason,omitempty"`
	SessionToken  *string  `json:"session_token"`
	DefaultScopes []string `json:"default_scopes,omitempty"`
	Code          *string  `json:"code"`
}

type ToolCallPayload struct {
	CallID     string         `json:"call_id"`
	Capability string         `json:"capability"`
	Arguments  map[string]any `json:"arguments"`
	TimeoutMS  int            `json:"timeout_ms,omitempty"`
}

type ToolResultPayload struct {
	CallID string `json:"call_id"`
	OK     bool   `json:"ok"`
	Data   any    `json:"data,omitempty"`
	Error  string `json:"error,omitempty"`
	Code   string `json:"code,omitempty"`
}

type ApprovalRequestPayload struct {
	ID             string         `json:"id"`
	Capability     string         `json:"capability"`
	Scope          *string        `json:"scope"`
	Reason         string         `json:"reason"`
	CallID         *string        `json:"call_id"`
	JobID          *string        `json:"job_id"`
	SuggestedGrant map[string]any `json:"suggested_grant"`
	Extra          map[string]any `json:"-"`
}

type ApprovalResponsePayload struct {
	ID        string         `json:"id"`
	Decision  string         `json:"decision"`
	Grant     map[string]any `json:"grant"`
	DecidedBy string         `json:"decided_by,omitempty"`
	Note      string         `json:"note,omitempty"`
}

// Decisions for approval.response.
const (
	DecisionApprove = "approve"
	DecisionDeny    = "deny"
	DecisionExpire  = "expire"
)

// ErrUnknownType is returned when a message carries a type outside the
// dispatch table (spec section 5.3: drop + error reply).
type ErrUnknownType struct{ Type MessageType }

func (e ErrUnknownType) Error() string { return fmt.Sprintf("unknown message type %q", e.Type) }

// ErrInvalidEnvelope wraps a schema validation failure.
type ErrInvalidEnvelope struct {
	Type   MessageType
	Reason string
}

func (e ErrInvalidEnvelope) Error() string {
	return fmt.Sprintf("invalid %s envelope: %s", e.Type, e.Reason)
}

// ErrUnknownNode is returned when a frame's node field disagrees with the
// identity this daemon holds. Cross-node traffic is never accepted.
type ErrUnknownNode struct{ Got, Want string }

func (e ErrUnknownNode) Error() string {
	return fmt.Sprintf("frame from unknown node %q (this node is %q)", e.Got, e.Want)
}
