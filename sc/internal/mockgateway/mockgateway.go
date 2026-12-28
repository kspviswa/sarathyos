// Package mockgateway is a small gateway that speaks docs/PROTOCOL.md. The node's
// end-to-end tests run against it, and it doubles as a worked example for the
// real one. It keeps everything in memory and is not a production gateway.
package mockgateway

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"

	"sarathyos/sc/internal/protocol"
)

// Node is what the gateway remembers about a node.
type Node struct {
	ID     string
	Key    string
	Status string
	// Code is what the settings page shows next to Accept.
	Code   string
	Name   string
	BootID string
	Tools  []map[string]any
	Online bool
	// Previous is the record a different key would replace. It stays valid until
	// a person accepts the new key: otherwise anyone who knows a node's name could
	// knock it out by connecting while it is offline.
	Previous *Node
}

// Frame is one message received from a logged-in node.
type Frame struct {
	Node string
	protocol.Envelope
}

type session struct {
	conn   *websocket.Conn
	codec  *protocol.Codec
	active bool
}

// Gateway is a running mock.
type Gateway struct {
	reg *protocol.Registry
	srv *http.Server
	ln  net.Listener

	mu       sync.Mutex
	key      ed25519.PrivateKey
	rotation *protocol.Rotation
	nodes    map[string]*Node
	sessions map[string]*session
	log      []Frame
	changed  chan struct{} // closed and replaced whenever anything happens
}

// Start listens on addr, such as 127.0.0.1:0.
func Start(addr string) (*Gateway, error) {
	reg, err := protocol.DefaultRegistry()
	if err != nil {
		return nil, err
	}
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	g := &Gateway{
		reg: reg, ln: ln, key: key,
		nodes: map[string]*Node{}, sessions: map[string]*session{}, changed: make(chan struct{}),
	}
	g.srv = &http.Server{Handler: http.HandlerFunc(g.serve), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = g.srv.Serve(ln) }()
	return g, nil
}

// Path is where nodes connect. The real gateway answers nowhere else, so neither does
// this one: a node that dials another path must fail here first.
const Path = "/ws/sc"

// URL is the address nodes dial.
func (g *Gateway) URL() string { return "ws://" + g.ln.Addr().String() + Path }

// Close stops the gateway and drops every node.
func (g *Gateway) Close() {
	_ = g.srv.Close()
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, s := range g.sessions {
		_ = s.conn.CloseNow()
	}
}

func (g *Gateway) notifyLocked() {
	close(g.changed)
	g.changed = make(chan struct{})
}

func (g *Gateway) serve(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != Path {
		http.NotFound(w, r)
		return
	}
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer func() { _ = conn.CloseNow() }()
	conn.SetReadLimit(8 << 10)
	ctx := r.Context()
	node, codec, err := g.login(ctx, conn)
	if err != nil {
		return
	}
	conn.SetReadLimit(1 << 20)

	// The session is registered only now, once the node has proven its key.
	// Doing it any earlier lets a stranger replace a real node by naming it.
	s := &session{conn: conn, codec: codec}
	g.mu.Lock()
	if old := g.sessions[node.ID]; old != nil {
		_ = old.conn.CloseNow()
	}
	g.sessions[node.ID] = s
	status := node.Status
	s.active = status == protocol.StatusAccepted
	node.Online = s.active
	g.notifyLocked()
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		if g.sessions[node.ID] == s {
			delete(g.sessions, node.ID)
			node.Online = false
		}
		g.notifyLocked()
		g.mu.Unlock()
	}()
	if write(ctx, s, protocol.TypeAuthResult, protocol.AuthResultPayload{Status: status}) != nil ||
		status == protocol.StatusRevoked || status == protocol.StatusRejected {
		return
	}

	for {
		_, raw, err := conn.Read(ctx)
		if err != nil {
			return
		}
		env, err := codec.Decode(raw)
		if err != nil || g.reg.AcceptsInbound(env.Type) {
			return // malformed, or a message only a gateway may send
		}
		g.mu.Lock()
		if !s.active {
			g.mu.Unlock()
			return // a node that is not accepted has nothing to say
		}
		if env.Type == protocol.TypeCapabilityUpd {
			var p protocol.CapabilityUpdatePayload
			_ = json.Unmarshal(env.Payload, &p)
			node.Tools = p.Capabilities
		}
		g.log = append(g.log, Frame{Node: node.ID, Envelope: env})
		g.notifyLocked()
		g.mu.Unlock()
	}
}

// login is the gateway's side of docs/PROTOCOL.md section 3.
func (g *Gateway) login(ctx context.Context, conn *websocket.Conn) (*Node, *protocol.Codec, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	codec := protocol.NewCodec(g.reg, "")
	var hello protocol.AuthHelloPayload
	env, err := read(ctx, conn, codec, protocol.TypeAuthHello, &hello)
	if err != nil {
		return nil, nil, err
	}
	codec = protocol.NewCodec(g.reg, env.Node)

	g.mu.Lock()
	key, rotation := g.key, g.rotation
	g.mu.Unlock()
	gwKey, nonce := protocol.PublicKey(key), protocol.NewNonce()
	transcript := func(role string) []byte {
		return protocol.LoginTranscript(role, env.Node, hello.PublicKey, gwKey, hello.Nonce, nonce)
	}
	if err := write(ctx, &session{conn: conn, codec: codec}, protocol.TypeAuthChallenge, protocol.AuthChallengePayload{
		PublicKey: gwKey, Nonce: nonce, RotatedFrom: rotation, Signature: protocol.Sign(key, transcript(protocol.RoleGateway)),
	}); err != nil {
		return nil, nil, err
	}
	var proof protocol.AuthProofPayload
	if _, err := read(ctx, conn, codec, protocol.TypeAuthProof, &proof); err != nil {
		return nil, nil, err
	}
	if !protocol.Verify(hello.PublicKey, transcript(protocol.RoleNode), proof.Signature) {
		return nil, nil, errors.New("the node did not prove its key")
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	known := g.nodes[env.Node]
	if known != nil && known.Previous != nil && known.Previous.recognises(hello) {
		known = known.Previous
	}
	n := known
	if known == nil || !known.recognises(hello) {
		// New, or a known name with a key it cannot account for, such as a
		// reinstalled machine. Either way a person has to look.
		if g.sessions[env.Node] != nil {
			return nil, nil, errors.New("this name is in use by another key")
		}
		n = &Node{ID: env.Node, Status: protocol.StatusPending, Previous: known}
		if known != nil && known.Status == protocol.StatusPending {
			n.Previous = known.Previous
		}
	}
	n.Key = hello.PublicKey
	g.nodes[env.Node] = n
	n.Code = protocol.PairCode(env.Node, n.Key, gwKey)
	n.Name, n.BootID = hello.Name, hello.BootID
	return n, codec, nil
}

// recognises reports whether hello comes from this node: its key, or a new one
// its key signed for.
func (n *Node) recognises(hello protocol.AuthHelloPayload) bool {
	return n.Key == hello.PublicKey ||
		protocol.VerifyRotation(hello.RotatedFrom, protocol.RoleNode, n.ID, n.Key, hello.PublicKey)
}

func read(ctx context.Context, conn *websocket.Conn, codec *protocol.Codec, want protocol.MessageType, out any) (protocol.Envelope, error) {
	_, raw, err := conn.Read(ctx)
	if err != nil {
		return protocol.Envelope{}, err
	}
	env, err := codec.DecodeInto(raw, nil)
	if err != nil {
		return env, err
	}
	if env.Type != want {
		return env, fmt.Errorf("got %s, want %s", env.Type, want)
	}
	return env, json.Unmarshal(env.Payload, out)
}

func write(ctx context.Context, s *session, t protocol.MessageType, payload any) error {
	env, err := s.codec.NewMsg(t, protocol.NewID(), payload)
	if err != nil {
		return err
	}
	raw, err := s.codec.Encode(env)
	if err != nil {
		return err
	}
	return s.conn.Write(ctx, websocket.MessageText, raw)
}

// SetStatus is the settings page: accept, reject or revoke a node.
func (g *Gateway) SetStatus(node, status string) error {
	g.mu.Lock()
	n, s := g.nodes[node], g.sessions[node]
	if n == nil {
		g.mu.Unlock()
		return fmt.Errorf("no node named %q", node)
	}
	n.Status = status
	switch {
	case status == protocol.StatusAccepted:
		n.Previous = nil
	case status == protocol.StatusRejected && n.Previous != nil:
		g.nodes[node] = n.Previous
	}
	if s != nil {
		s.active = status == protocol.StatusAccepted
		n.Online = s.active
	}
	g.notifyLocked()
	g.mu.Unlock()
	if s == nil {
		return nil
	}
	return write(context.Background(), s, protocol.TypeAuthResult, protocol.AuthResultPayload{Status: status})
}

// Send sends a message to a node that is logged in and accepted.
func (g *Gateway) Send(node string, t protocol.MessageType, payload any) error {
	g.mu.Lock()
	s := g.sessions[node]
	ok := s != nil && s.active
	g.mu.Unlock()
	if !ok {
		return fmt.Errorf("%s is not online", node)
	}
	return write(context.Background(), s, t, payload)
}

// RotateKey replaces the gateway key, signed for by the old one, and drops every
// node so each learns the new key as it returns.
func (g *Gateway) RotateKey() error {
	_, next, err := ed25519.GenerateKey(nil)
	if err != nil {
		return err
	}
	g.mu.Lock()
	from, to := protocol.PublicKey(g.key), protocol.PublicKey(next)
	g.rotation = &protocol.Rotation{
		Key:       from,
		Signature: protocol.Sign(g.key, protocol.RotationStatement(protocol.RoleGateway, "", from, to)),
	}
	g.key = next
	g.mu.Unlock()
	g.Drop()
	return nil
}

// ReplaceKey changes the key without the old one's consent, as an impostor would.
func (g *Gateway) ReplaceKey() error {
	if err := g.RotateKey(); err != nil {
		return err
	}
	g.mu.Lock()
	g.rotation = nil
	g.mu.Unlock()
	return nil
}

// Drop cuts every connection.
func (g *Gateway) Drop() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, s := range g.sessions {
		_ = s.conn.CloseNow()
	}
}

// Node returns a copy of what is known about a node.
func (g *Gateway) Node(id string) (Node, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	n := g.nodes[id]
	if n == nil {
		return Node{}, false
	}
	return *n, true
}

// Nodes lists every node.
func (g *Gateway) Nodes() []Node {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]Node, 0, len(g.nodes))
	for _, n := range g.nodes {
		out = append(out, *n)
	}
	return out
}

// Frames returns everything received so far.
func (g *Gateway) Frames() []Frame {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]Frame(nil), g.log...)
}

// Wait blocks until cond is true or the timeout passes, and reports which.
func (g *Gateway) Wait(timeout time.Duration, cond func() bool) bool {
	deadline := time.After(timeout)
	for {
		g.mu.Lock()
		changed := g.changed
		g.mu.Unlock()
		if cond() {
			return true
		}
		select {
		case <-changed:
		case <-deadline:
			return cond()
		}
	}
}
