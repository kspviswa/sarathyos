// Package protocol implements the Sarathy Clients wire protocol: the versioned
// envelope, the schema registry that validates every message, and the
// WebSocket client that dials OUT to the gateway.
//
// Per docs/PROTOCOL.md section 1, the node never accepts inbound
// connections; it originates the TCP/TLS connection and the gateway is the
// only listener.
package protocol

import (
	"encoding/json"
	"fmt"
	"time"
)

// Version is the envelope version this build speaks (docs/PROTOCOL.md
// section 2). Bumping it requires a schema change in protos/.
const Version = 2

// MessageType is the strict dispatch key (spec section 5.3). There is no
// free-form type: unknown types are dropped with an error reply.
type MessageType string

// The complete set (docs/PROTOCOL.md section 5).
const (
	TypeAuthHello       MessageType = "auth.hello"
	TypeAuthChallenge   MessageType = "auth.challenge"
	TypeAuthProof       MessageType = "auth.proof"
	TypeAuthResult      MessageType = "auth.result"
	TypeCapabilityUpd   MessageType = "capability.update"
	TypeHeartbeat       MessageType = "heartbeat"
	TypeToolCall        MessageType = "tool.call"
	TypeToolResult      MessageType = "tool.result"
	TypeJobSubmit       MessageType = "job.submit"
	TypeJobStatus       MessageType = "job.status"
	TypeJobEvents       MessageType = "job.events"
	TypeJobCancel       MessageType = "job.cancel"
	TypeApprovalRequest MessageType = "approval.request"
	TypeApprovalUpdate  MessageType = "approval.update"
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

// Result codes carried by tool.result and job.status.
const (
	CodeOK               = ""
	CodeNeedsApproval    = "needs_approval"
	CodeDenied           = "denied"
	CodeExpired          = "expired"
	CodeNotFound         = "not_found"
	CodeDisabled         = "disabled"
	CodeScopeViolation   = "scope_violation"
	CodeInvalidArguments = "invalid_arguments"
	CodeBusy             = "busy"
	CodeInternal         = "internal"
)

// How a pending approval ended (approval.update).
const (
	OutcomeApproved = "approved"
	OutcomeDenied   = "denied"
	OutcomeExpired  = "expired"
	OutcomeCanceled = "canceled"
)

// Payload structs. Fields map 1:1 onto the payload schemas; tags are contract.

type HeartbeatPayload struct {
	UptimeS      int64   `json:"uptime_s"`
	Load1        float64 `json:"load1,omitempty"`
	MemFreeBytes int64   `json:"mem_free_bytes,omitempty"`
	State        string  `json:"state,omitempty"`
	ActiveCalls  int     `json:"active_calls,omitempty"`
}

type CapabilityUpdatePayload struct {
	Hash         string           `json:"hash"`
	Capabilities []map[string]any `json:"capabilities"`
}

type ToolCallPayload struct {
	CallID     string         `json:"call_id"`
	Capability string         `json:"capability"`
	Workspace  string         `json:"workspace,omitempty"`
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

type JobSubmitPayload struct {
	JobID      string         `json:"job_id"`
	Capability string         `json:"capability"`
	Workspace  string         `json:"workspace,omitempty"`
	Arguments  map[string]any `json:"arguments"`
}

type JobStatusPayload struct {
	JobID   string         `json:"job_id"`
	State   string         `json:"state"`
	Message string         `json:"message,omitempty"`
	Code    string         `json:"code,omitempty"`
	Output  map[string]any `json:"output,omitempty"`
}

type JobEventPayload struct {
	JobID string `json:"job_id"`
	Seq   int    `json:"seq"`
	Kind  string `json:"kind"`
	Data  string `json:"data"`
}

type JobCancelPayload struct {
	JobID  string `json:"job_id"`
	Reason string `json:"reason,omitempty"`
}

// ApprovalRequestPayload tells the gateway a person is needed at the node. There
// is no message by which the gateway could answer.
type ApprovalRequestPayload struct {
	ID         string `json:"id"`
	Capability string `json:"capability"`
	Workspace  string `json:"workspace,omitempty"`
	Reason     string `json:"reason"`
	CallID     string `json:"call_id,omitempty"`
	JobID      string `json:"job_id,omitempty"`
	ExpiresAt  string `json:"expires_at"`
}

type ApprovalUpdatePayload struct {
	ID      string `json:"id"`
	Outcome string `json:"outcome"`
}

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
