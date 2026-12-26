package protocol

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// This file is the login of docs/PROTOCOL.md section 3: mutual Ed25519
// challenge and response, the pairing code, and key rotation. The gateway repo
// implements the same rules in Python, so every string below is contract;
// protos/testdata/auth_vectors.json pins them.

// Roles keep a signature made by one side from ever being valid for the other.
const (
	RoleNode    = "node"
	RoleGateway = "gateway"
)

// Login outcomes (auth.result status).
const (
	StatusAccepted = "accepted"
	StatusPending  = "pending"
	StatusRejected = "rejected"
	StatusRevoked  = "revoked"
)

const signatureDomain = "sarathy-sc/2"

// loginTimeout bounds each wait during login, except the wait for a human.
const loginTimeout = 15 * time.Second

// ErrGatewayChanged means the peer is not the gateway this node paired with.
var ErrGatewayChanged = errors.New("the gateway presented a different key from the one this node paired with; " +
	"if you replaced the gateway, run 'sc unpair' and pair again")

// ErrRefused is a login the gateway answered with anything but accepted.
type ErrRefused struct{ Status, Reason string }

func (e ErrRefused) Error() string {
	if e.Reason == "" {
		return "the gateway answered " + e.Status
	}
	return "the gateway answered " + e.Status + ": " + e.Reason
}

// Rotation is a statement by a previous key that a new one replaces it.
type Rotation struct {
	Key       string `json:"key"`
	Signature string `json:"signature"`
}

type AuthHelloPayload struct {
	PublicKey   string    `json:"public_key"`
	Nonce       string    `json:"nonce"`
	BootID      string    `json:"boot_id"`
	Version     string    `json:"version"`
	Name        string    `json:"name,omitempty"`
	Platform    string    `json:"platform,omitempty"`
	Arch        string    `json:"arch,omitempty"`
	RotatedFrom *Rotation `json:"rotated_from,omitempty"`
}

type AuthChallengePayload struct {
	PublicKey   string    `json:"public_key"`
	Nonce       string    `json:"nonce"`
	Signature   string    `json:"signature"`
	RotatedFrom *Rotation `json:"rotated_from,omitempty"`
}

type AuthProofPayload struct {
	Signature string `json:"signature"`
}

type AuthResultPayload struct {
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

// EncodeKey renders key material, nonces and signatures for the wire.
func EncodeKey(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// DecodeKey reads a wire public key. Strict, so one key has one spelling and
// comparing the text is comparing the key.
func DecodeKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%q is not an Ed25519 public key", s)
	}
	return b, nil
}

// PublicKey returns the wire form of a private key's public half.
func PublicKey(k ed25519.PrivateKey) string { return EncodeKey(k.Public().(ed25519.PublicKey)) }

// NewNonce returns 32 random bytes in wire form.
func NewNonce() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand unavailable: " + err.Error())
	}
	return EncodeKey(b)
}

// LoginTranscript is the exact text each side signs. It names both keys and both
// nonces, so a signature is good for one connection between these two parties.
func LoginTranscript(role, node, nodeKey, gatewayKey, nodeNonce, gatewayNonce string) []byte {
	return []byte(strings.Join([]string{
		signatureDomain, "login", role, node, nodeKey, gatewayKey, nodeNonce, gatewayNonce,
	}, "\n"))
}

// RotationStatement is the text a previous key signs to hand over to a new one.
// node is empty for the gateway's own key.
func RotationStatement(role, node, oldKey, newKey string) []byte {
	return []byte(strings.Join([]string{signatureDomain, "rotate", role, node, oldKey, newKey}, "\n"))
}

// Sign returns the wire form of a signature.
func Sign(k ed25519.PrivateKey, msg []byte) string { return EncodeKey(ed25519.Sign(k, msg)) }

// Verify checks a wire signature against a wire public key.
func Verify(key string, msg []byte, sig string) bool {
	pub, err := DecodeKey(key)
	if err != nil {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(sig)
	return err == nil && ed25519.Verify(pub, msg, raw)
}

// VerifyRotation reports whether r is the handover from a trusted key to newKey.
func VerifyRotation(r *Rotation, role, node, trusted, newKey string) bool {
	return r != nil && r.Key == trusted &&
		Verify(trusted, RotationStatement(role, node, trusted, newKey), r.Signature)
}

var crockford = base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)

// PairCode is what the human compares on both screens. It covers both keys, so
// matching codes mean nobody sits in the middle.
//
// It is 100 bits because an interceptor picks a key on each side: they need any
// two values to collide, which halves the effective length.
func PairCode(node, nodeKey, gatewayKey string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{signatureDomain, "pair", node, nodeKey, gatewayKey}, "\n")))
	text := crockford.EncodeToString(sum[:])[:20]
	return strings.Join([]string{text[:4], text[4:8], text[8:12], text[12:16], text[16:]}, "-")
}

// FrameIO is one connection during login.
type FrameIO interface {
	Send(ctx context.Context, t MessageType, payload any) error
	Recv(ctx context.Context) (Envelope, error)
}

// Login is the node's side of the handshake.
type Login struct {
	Node  string
	Key   ed25519.PrivateKey
	Hello AuthHelloPayload // descriptive fields and RotatedFrom; key and nonce are filled in
	// GatewayKey is the pinned gateway. Empty only while pairing, when any
	// gateway is provisionally accepted and the human checks the code.
	GatewayKey string
	// OnPending is called with the pairing code. Login then waits for the human.
	// Nil means pending is an error.
	OnPending func(code string)
}

// Run performs the handshake and returns the gateway's key, which differs from
// l.GatewayKey only after a proven rotation or a first pairing.
func (l Login) Run(ctx context.Context, io FrameIO) (string, error) {
	hello := l.Hello
	hello.PublicKey, hello.Nonce = PublicKey(l.Key), NewNonce()
	if err := io.Send(ctx, TypeAuthHello, hello); err != nil {
		return "", err
	}

	var ch AuthChallengePayload
	if err := expect(ctx, io, loginTimeout, TypeAuthChallenge, &ch); err != nil {
		return "", err
	}
	if l.GatewayKey != "" && ch.PublicKey != l.GatewayKey &&
		!VerifyRotation(ch.RotatedFrom, RoleGateway, "", l.GatewayKey, ch.PublicKey) {
		return "", ErrGatewayChanged
	}
	transcript := func(role string) []byte {
		return LoginTranscript(role, l.Node, hello.PublicKey, ch.PublicKey, hello.Nonce, ch.Nonce)
	}
	if !Verify(ch.PublicKey, transcript(RoleGateway), ch.Signature) {
		return "", errors.New("the gateway could not prove it holds its key")
	}
	if err := io.Send(ctx, TypeAuthProof, AuthProofPayload{Signature: Sign(l.Key, transcript(RoleNode))}); err != nil {
		return "", err
	}

	wait := loginTimeout
	for {
		var res AuthResultPayload
		if err := expect(ctx, io, wait, TypeAuthResult, &res); err != nil {
			return "", err
		}
		switch {
		case res.Status == StatusAccepted:
			return ch.PublicKey, nil
		case res.Status == StatusPending && l.OnPending != nil:
			l.OnPending(PairCode(l.Node, hello.PublicKey, ch.PublicKey))
			wait = 0
		default:
			return "", ErrRefused{Status: res.Status, Reason: res.Reason}
		}
	}
}

// expect reads the one message type login allows next. Anything else ends the
// attempt: before login there is nothing to dispatch to.
func expect(ctx context.Context, io FrameIO, wait time.Duration, want MessageType, out any) error {
	if wait > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, wait)
		defer cancel()
	}
	env, err := io.Recv(ctx)
	if err != nil {
		return fmt.Errorf("login: waiting for %s: %w", want, err)
	}
	if env.Type != want {
		return fmt.Errorf("login: got %s while waiting for %s", env.Type, want)
	}
	return json.Unmarshal(env.Payload, out)
}
