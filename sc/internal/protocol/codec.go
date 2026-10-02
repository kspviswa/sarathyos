package protocol

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

// Codec encodes and decodes envelopes. Every decode validates against the
// schema registry before the caller ever sees the frame.
type Codec struct {
	reg    *Registry
	nodeID string
}

// NewCodec builds a codec for the given local node identity.
func NewCodec(reg *Registry, nodeID string) *Codec {
	return &Codec{reg: reg, nodeID: nodeID}
}

// Node returns the identity this codec stamps on outbound frames.
func (c *Codec) Node() string { return c.nodeID }

// Registry exposes the loaded schema registry.
func (c *Codec) Registry() *Registry { return c.reg }

// NewMsg builds a validated outbound envelope from a payload value.
func (c *Codec) NewMsg(msgType MessageType, id string, payload any) (Envelope, error) {
	if !c.reg.Known(msgType) {
		return Envelope{}, ErrUnknownType{Type: msgType}
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return Envelope{}, fmt.Errorf("marshal %s payload: %w", msgType, err)
	}
	env := Envelope{
		V:       Version,
		Type:    msgType,
		ID:      id,
		Node:    c.nodeID,
		TS:      Now(),
		Payload: raw,
	}
	// Encode-time validation: an SC must never be able to emit a frame that its
	// own schema registry rejects.
	if err := c.reg.Validate(env); err != nil {
		return Envelope{}, err
	}
	return env, nil
}

// Encode marshals a validated envelope to the wire.
func (c *Codec) Encode(env Envelope) ([]byte, error) {
	if err := c.reg.Validate(env); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(env); err != nil {
		return nil, fmt.Errorf("encode %s: %w", env.Type, err)
	}
	return buf.Bytes(), nil
}

// Decode parses and validates an inbound frame. Frames whose node field is
// neither empty nor this node are rejected: a node never acts on traffic
// addressed to a different identity.
func (c *Codec) Decode(raw []byte) (Envelope, error) {
	if err := c.reg.ValidateBytes(raw); err != nil {
		return Envelope{}, err
	}
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return Envelope{}, fmt.Errorf("decode: %w", err)
	}
	if env.Node != "" && env.Node != c.nodeID && c.nodeID != "" {
		return Envelope{}, ErrUnknownNode{Got: env.Node, Want: c.nodeID}
	}
	return env, nil
}

// DecodeInto validates a frame and unmarshals its payload into out.
func (c *Codec) DecodeInto(raw []byte, out any) (Envelope, error) {
	env, err := c.Decode(raw)
	if err != nil {
		return Envelope{}, err
	}
	if out != nil {
		if err := json.Unmarshal(env.Payload, out); err != nil {
			return Envelope{}, fmt.Errorf("decode %s payload: %w", env.Type, err)
		}
	}
	return env, nil
}

// Reply builds a frame whose id is derived from the request id, keeping
// correlation without a free-form field.
func (c *Codec) Reply(reqID string, msgType MessageType, payload any) (Envelope, error) {
	if reqID == "" {
		reqID = NewID()
	}
	return c.NewMsg(msgType, "re:"+reqID, payload)
}

// NewID returns a random, URL-safe message id.
func NewID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failure is fatal for an id generator; fall back to time.
		return fmt.Sprintf("m-%d", len(b))
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])
}

// RandomToken returns n bytes of hex randomness (nonces, pairing keys).
func RandomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand unavailable: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// KeyProof is what the SC sends at pairing: sha256 hex of the pairing key.
// The gateway stores only this value, so a DB leak does not yield the key.
func KeyProof(pairingKey string) string {
	sum := sha256.Sum256([]byte(pairingKey))
	return hex.EncodeToString(sum[:])
}
