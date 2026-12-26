package protocol

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite protos/testdata/auth_vectors.json")

// vectors are fixed inputs and the exact strings both ends must produce. The
// gateway's Python tests read the same file.
type vectors struct {
	Note               string   `json:"note"`
	Node               string   `json:"node"`
	NodeSeed           string   `json:"node_seed"`
	NodeKey            string   `json:"node_public_key"`
	GatewaySeed        string   `json:"gateway_seed"`
	GatewayKey         string   `json:"gateway_public_key"`
	NodeNonce          string   `json:"node_nonce"`
	GatewayNonce       string   `json:"gateway_nonce"`
	GatewayTranscript  string   `json:"gateway_transcript"`
	GatewaySignature   string   `json:"gateway_signature"`
	NodeTranscript     string   `json:"node_transcript"`
	NodeSignature      string   `json:"node_signature"`
	PairCode           string   `json:"pair_code"`
	NewNodeKey         string   `json:"new_node_public_key"`
	NodeRotation       string   `json:"node_rotation_statement"`
	NodeRotationSig    string   `json:"node_rotation_signature"`
	NewGatewayKey      string   `json:"new_gateway_public_key"`
	GatewayRotation    string   `json:"gateway_rotation_statement"`
	GatewayRotationSig string   `json:"gateway_rotation_signature"`
	InvalidPublicKeys  []string `json:"invalid_public_keys"`
}

func seedKey(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed([]byte(strings.Repeat(string(rune(b)), ed25519.SeedSize)))
}

func buildVectors() vectors {
	node, gw, node2, gw2 := seedKey(1), seedKey(2), seedKey(3), seedKey(4)
	v := vectors{
		Note:     "Test keys only. All binary values are unpadded base64url. See docs/PROTOCOL.md section 3.",
		Node:     "build-mac",
		NodeSeed: EncodeKey(node.Seed()), NodeKey: PublicKey(node),
		GatewaySeed: EncodeKey(gw.Seed()), GatewayKey: PublicKey(gw),
		NodeNonce:    EncodeKey([]byte(strings.Repeat("\x05", 32))),
		GatewayNonce: EncodeKey([]byte(strings.Repeat("\x06", 32))),
		NewNodeKey:   PublicKey(node2), NewGatewayKey: PublicKey(gw2),
	}
	gt := LoginTranscript(RoleGateway, v.Node, v.NodeKey, v.GatewayKey, v.NodeNonce, v.GatewayNonce)
	nt := LoginTranscript(RoleNode, v.Node, v.NodeKey, v.GatewayKey, v.NodeNonce, v.GatewayNonce)
	nr := RotationStatement(RoleNode, v.Node, v.NodeKey, v.NewNodeKey)
	gr := RotationStatement(RoleGateway, "", v.GatewayKey, v.NewGatewayKey)
	v.GatewayTranscript, v.GatewaySignature = string(gt), Sign(gw, gt)
	v.NodeTranscript, v.NodeSignature = string(nt), Sign(node, nt)
	v.NodeRotation, v.NodeRotationSig = string(nr), Sign(node, nr)
	v.GatewayRotation, v.GatewayRotationSig = string(gr), Sign(gw, gr)
	v.PairCode = PairCode(v.Node, v.NodeKey, v.GatewayKey)
	last := v.NodeKey[len(v.NodeKey)-1:]
	alphabet := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	v.InvalidPublicKeys = []string{
		"", v.NodeKey + "=", v.NodeKey[:42],
		// Same key, different spelling: the spare bits of the last character are set.
		v.NodeKey[:42] + string(alphabet[strings.Index(alphabet, last)+1]),
	}
	return v
}

// These strings are the contract with the gateway. If this fails, every paired
// node stops logging in after an upgrade.
func TestLoginStringsMatchThePublishedVectors(t *testing.T) {
	path := filepath.Join(findProtos(t), "testdata", "auth_vectors.json")
	raw, err := json.MarshalIndent(buildVectors(), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(raw, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(want)) != string(raw) {
		t.Fatalf("login strings changed:\n%s", raw)
	}
	for _, bad := range buildVectors().InvalidPublicKeys {
		if _, err := DecodeKey(bad); err == nil {
			t.Errorf("%q was accepted as a public key", bad)
		}
	}
}

// peer is a scripted gateway.
type peer struct {
	key      ed25519.PrivateKey
	rotation *Rotation
	forge    func(*AuthChallengePayload)
	results  []AuthResultPayload
	first    MessageType // sent instead of the challenge when set

	hello AuthHelloPayload
	nonce string
	proof string
	step  int
}

func (p *peer) Send(_ context.Context, t MessageType, payload any) error {
	switch v := payload.(type) {
	case AuthHelloPayload:
		p.hello = v
	case AuthProofPayload:
		p.proof = v.Signature
	}
	return nil
}

func (p *peer) Recv(ctx context.Context) (Envelope, error) {
	p.step++
	if p.step == 1 {
		if p.first != "" {
			return Envelope{Type: p.first, Payload: json.RawMessage(`{}`)}, nil
		}
		p.nonce = NewNonce()
		pub := PublicKey(p.key)
		ch := AuthChallengePayload{PublicKey: pub, Nonce: p.nonce, RotatedFrom: p.rotation,
			Signature: Sign(p.key, LoginTranscript(RoleGateway, "n", p.hello.PublicKey, pub, p.hello.Nonce, p.nonce))}
		if p.forge != nil {
			p.forge(&ch)
		}
		raw, _ := json.Marshal(ch)
		return Envelope{Type: TypeAuthChallenge, Payload: raw}, nil
	}
	if p.step-2 >= len(p.results) {
		<-ctx.Done()
		return Envelope{}, ctx.Err()
	}
	raw, _ := json.Marshal(p.results[p.step-2])
	return Envelope{Type: TypeAuthResult, Payload: raw}, nil
}

func accepted() []AuthResultPayload { return []AuthResultPayload{{Status: StatusAccepted}} }

func login(p *peer, pinned string, onPending func(string)) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return Login{Node: "n", Key: seedKey(1), GatewayKey: pinned, OnPending: onPending}.Run(ctx, p)
}

func TestLoginProvesBothSides(t *testing.T) {
	p := &peer{key: seedKey(2), results: accepted()}
	pin := PublicKey(p.key)
	got, err := login(p, pin, nil)
	if err != nil || got != pin {
		t.Fatalf("key = %s, err = %v", got, err)
	}
	if !Verify(p.hello.PublicKey, LoginTranscript(RoleNode, "n", p.hello.PublicKey, pin, p.hello.Nonce, p.nonce), p.proof) {
		t.Error("the node's proof does not verify")
	}
	// The same proof must be worthless on any other connection.
	if Verify(p.hello.PublicKey, LoginTranscript(RoleNode, "n", p.hello.PublicKey, pin, p.hello.Nonce, NewNonce()), p.proof) {
		t.Error("a recorded proof could be replayed")
	}
}

func TestNodeSignsNothingForAnUnprovenGateway(t *testing.T) {
	real, impostor := seedKey(2), seedKey(9)
	statement := func(signer ed25519.PrivateKey, role string) *Rotation {
		return &Rotation{Key: PublicKey(real),
			Signature: Sign(signer, RotationStatement(role, "", PublicKey(real), PublicKey(impostor)))}
	}
	for name, p := range map[string]*peer{
		"another key":                   {key: impostor},
		"rotation signed by itself":     {key: impostor, rotation: statement(impostor, RoleGateway)},
		"rotation for the other role":   {key: impostor, rotation: statement(real, RoleNode)},
		"the right key, no private key": {key: impostor, forge: func(c *AuthChallengePayload) { c.PublicKey = PublicKey(real) }},
		"a different nonce":             {key: real, forge: func(c *AuthChallengePayload) { c.Nonce = NewNonce() }},
		"skips the proof":               {key: real, first: TypeAuthResult},
		"sends work before login":       {key: real, first: TypeToolCall},
	} {
		p.results = accepted()
		if _, err := login(p, PublicKey(real), nil); err == nil {
			t.Errorf("%s: login succeeded", name)
		}
		if p.proof != "" {
			t.Errorf("%s: the node signed for it", name)
		}
	}
}

func TestGatewayRotationIsFollowed(t *testing.T) {
	old, next := seedKey(2), seedKey(3)
	p := &peer{key: next, results: accepted(), rotation: &Rotation{Key: PublicKey(old),
		Signature: Sign(old, RotationStatement(RoleGateway, "", PublicKey(old), PublicKey(next)))}}
	if got, err := login(p, PublicKey(old), nil); err != nil || got != PublicKey(next) {
		t.Fatalf("key = %s, err = %v", got, err)
	}
}

func TestPendingWaitsOnlyWhilePairing(t *testing.T) {
	steps := []AuthResultPayload{{Status: StatusPending}, {Status: StatusAccepted}}
	var refused ErrRefused
	if _, err := login(&peer{key: seedKey(2), results: steps}, PublicKey(seedKey(2)), nil); !errors.As(err, &refused) || refused.Status != StatusPending {
		t.Errorf("a paired node must not sit waiting: %v", err)
	}
	code := ""
	key, err := login(&peer{key: seedKey(2), results: steps}, "", func(c string) { code = c })
	if err != nil || code != PairCode("n", PublicKey(seedKey(1)), key) {
		t.Errorf("code = %q, err = %v", code, err)
	}
	for _, status := range []string{StatusRejected, StatusRevoked} {
		_, err := login(&peer{key: seedKey(2), results: []AuthResultPayload{{Status: status}}}, "", func(string) {})
		if !errors.As(err, &refused) || refused.Status != status {
			t.Errorf("%s: err = %v", status, err)
		}
	}
}

func TestPairCodeDependsOnEveryPart(t *testing.T) {
	a, b := PublicKey(seedKey(1)), PublicKey(seedKey(2))
	base := PairCode("n", a, b)
	for _, other := range []string{PairCode("m", a, b), PairCode("n", b, b), PairCode("n", a, a), PairCode("n", b, a)} {
		if other == base {
			t.Error("two different pairings show the same code")
		}
	}
}
