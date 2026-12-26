package protocol

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// DefaultHeartbeatInterval is the spec's 30s cadence (section 5.3).
const DefaultHeartbeatInterval = 30 * time.Second

// Backoff bounds for reconnect. The node dials OUT; losing the gateway must
// never take the SC down, it just retries with jittered exponential backoff.
const (
	backoffMin = 500 * time.Millisecond
	backoffMax = 30 * time.Second
	// refusedRetry paces a node the gateway turned away. Retrying quickly cannot
	// help, because a person has to act first.
	refusedRetry   = 2 * time.Minute
	dialTimeoutDef = 10 * time.Second
)

// ClientOptions configures the WS dial-out client.
type ClientOptions struct {
	URL               string
	HeartbeatInterval time.Duration
	DialTimeout       time.Duration
	Logger            *slog.Logger
	OnConnected       func(ctx context.Context) error
	OnDisconnected    func()
	// Login authenticates each new socket before anything else crosses it.
	// Required: a client without one refuses to connect.
	Login func(ctx context.Context, io FrameIO) error
	// OnRefused is called when the gateway ends an accepted login, normally
	// because the node was revoked.
	OnRefused         func(ErrRefused)
	ReconnectDisabled bool
}

// Handler processes one validated inbound envelope.
type Handler func(ctx context.Context, env Envelope) error

// Client is the SC's outbound WebSocket connection. Exactly one goroutine
// reads and one writes; handlers run sequentially so the dispatch table stays
// deterministic.
type Client struct {
	opts    ClientOptions
	codec   *Codec
	conn    *websocket.Conn
	writeMu sync.Mutex

	mu      sync.RWMutex
	closed  bool
	lastErr error
}

// NewClient builds a dial-out client. codec supplies identity + validation.
func NewClient(codec *Codec, opts ClientOptions) *Client {
	if opts.HeartbeatInterval <= 0 {
		opts.HeartbeatInterval = DefaultHeartbeatInterval
	}
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = dialTimeoutDef
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	return &Client{opts: opts, codec: codec}
}

// Connected reports whether a live session exists.
func (c *Client) Connected() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.conn != nil
}

// LastError returns the most recent connection error, if any.
func (c *Client) LastError() error {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.lastErr
}

func (c *Client) setConn(conn *websocket.Conn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.conn = conn
	c.lastErr = nil
}

func (c *Client) clearConn() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.conn = nil
}

// Run dials out and serves the connection until ctx is cancelled. Reconnects
// with jittered exponential backoff. It returns only on ctx cancellation.
func (c *Client) Run(ctx context.Context, handler Handler) error {
	backoff := backoffMin
	for {
		if ctx.Err() != nil {
			return nil
		}
		linked, err := c.session(ctx, handler)
		if linked {
			backoff = backoffMin
		}
		wait := jitter(backoff)
		if errors.As(err, new(ErrRefused)) || errors.Is(err, ErrGatewayChanged) {
			wait = jitter(refusedRetry)
		}
		switch {
		case ctx.Err() != nil:
			return nil
		case c.isClosed():
			return nil
		case err != nil:
			c.mu.Lock()
			c.lastErr = err
			c.mu.Unlock()
			c.opts.Logger.Warn("sc link down", "err", err, "retry_in", wait)
		}

		if c.opts.ReconnectDisabled {
			if err != nil {
				return err
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
		backoff *= 2
		if backoff > backoffMax {
			backoff = backoffMax
		}
	}
}

func (c *Client) isClosed() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.closed
}

// Close tears down the client and any live session.
func (c *Client) Close() {
	c.mu.Lock()
	c.closed = true
	conn := c.conn
	c.conn = nil
	c.mu.Unlock()
	if conn != nil {
		_ = conn.Close(websocket.StatusNormalClosure, "sc shutting down")
	}
}

// session performs one dial, login and read loop. linked reports whether login
// succeeded, so a later drop starts its retries from the short end again.
func (c *Client) session(ctx context.Context, handler Handler) (linked bool, err error) {
	if c.opts.Login == nil {
		return false, errors.New("sc: refusing to connect without a login")
	}
	conn, err := dialLogin(ctx, c.codec, c.opts.URL, c.opts.DialTimeout, c.opts.Login)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close(websocket.StatusNormalClosure, "") }()
	conn.SetReadLimit(inboundLimit)

	c.setConn(conn)
	defer func() {
		c.clearConn()
		if c.opts.OnDisconnected != nil {
			c.opts.OnDisconnected()
		}
	}()
	c.opts.Logger.Info("sc linked", "url", c.opts.URL, "node", c.codec.Node())
	if c.opts.OnConnected != nil {
		if err := c.opts.OnConnected(ctx); err != nil {
			return true, fmt.Errorf("post-connect hook: %w", err)
		}
	}
	return true, c.readLoop(ctx, conn, handler)
}

// dialLogin opens a socket and authenticates it. Until login succeeds the peer is
// a stranger, so it gets little to work with, and the caller keeps the socket
// private so no other goroutine can send through it.
func dialLogin(
	ctx context.Context, codec *Codec, url string, timeout time.Duration, login func(context.Context, FrameIO) error,
) (*websocket.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, _, err := websocket.Dial(dialCtx, url, nil)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", url, err)
	}
	conn.SetReadLimit(8 << 10)
	if err := login(ctx, loginIO{codec, conn}); err != nil {
		_ = conn.Close(websocket.StatusNormalClosure, "")
		return nil, err
	}
	return conn, nil
}

// LoginOnce connects, runs login and hangs up. Pairing uses it: a node that is
// not paired yet has nothing else to say.
func LoginOnce(ctx context.Context, codec *Codec, url string, timeout time.Duration, login func(context.Context, FrameIO) error) error {
	conn, err := dialLogin(ctx, codec, url, timeout, login)
	if err != nil {
		return err
	}
	return conn.Close(websocket.StatusNormalClosure, "")
}

// inboundLimit bounds a frame from the gateway. The largest legitimate one is a
// files.write, so this is also the practical size limit for a remote write.
const inboundLimit = 256 << 10

// loginIO is the only access to a socket that has not logged in.
type loginIO struct {
	codec *Codec
	conn  *websocket.Conn
}

func (l loginIO) Send(ctx context.Context, t MessageType, payload any) error {
	env, err := l.codec.NewMsg(t, NewID(), payload)
	if err != nil {
		return err
	}
	raw, err := l.codec.Encode(env)
	if err != nil {
		return err
	}
	return l.conn.Write(ctx, websocket.MessageText, raw)
}

func (l loginIO) Recv(ctx context.Context) (Envelope, error) {
	_, raw, err := l.conn.Read(ctx)
	if err != nil {
		return Envelope{}, err
	}
	return l.codec.Decode(raw)
}

func (c *Client) readLoop(ctx context.Context, conn *websocket.Conn, handler Handler) error {
	for {
		typ, raw, err := conn.Read(ctx)
		if err != nil {
			if ctx.Err() != nil || c.isClosed() {
				return nil
			}
			return fmt.Errorf("link lost: %w", err)
		}
		if typ != websocket.MessageText {
			c.opts.Logger.Warn("dropping non-text frame", "type", typ)
			continue
		}
		env, err := c.codec.Decode(raw)
		if err != nil {
			c.opts.Logger.Warn("dropping invalid frame", "err", err)
			c.replyError(ctx, raw, err)
			continue
		}
		if !c.codec.Registry().AcceptsInbound(env.Type) {
			c.opts.Logger.Warn("dropping out-of-direction frame", "type", env.Type)
			continue
		}
		if env.Type == TypeAuthResult {
			var res AuthResultPayload
			if err := json.Unmarshal(env.Payload, &res); err != nil || res.Status == StatusAccepted {
				continue
			}
			refused := ErrRefused(res)
			if c.opts.OnRefused != nil {
				c.opts.OnRefused(refused)
			}
			return refused
		}
		if err := handler(ctx, env); err != nil {
			c.opts.Logger.Error("handler failed", "type", env.Type, "err", err)
		}
	}
}

// replyError answers a malformed frame with a tool.result carrying the
// protocol error code, when we can correlate one.
func (c *Client) replyError(ctx context.Context, raw []byte, cause error) {
	var probe struct {
		ID      string `json:"id"`
		Payload struct {
			CallID string `json:"call_id"`
		} `json:"payload"`
	}
	_ = json.Unmarshal(raw, &probe)
	if probe.Payload.CallID == "" {
		// Nothing to correlate: the spec says drop.
		return
	}
	env, err := c.codec.NewMsg(TypeToolResult, "re:"+probe.ID, ToolResultPayload{
		CallID: probe.Payload.CallID,
		OK:     false,
		Code:   CodeInvalidArguments,
		Error:  cause.Error(),
	})
	if err != nil {
		return
	}
	if err := c.Send(ctx, env); err != nil {
		c.opts.Logger.Debug("error reply failed", "err", err)
	}
}

// Send marshals and writes a frame. Write errors surface to the caller so the
// core can decide whether to drop the connection.
func (c *Client) Send(ctx context.Context, env Envelope) error {
	data, err := c.codec.Encode(env)
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.mu.RLock()
	conn := c.conn
	c.mu.RUnlock()
	if conn == nil {
		return errors.New("sc: not connected")
	}
	writeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return conn.Write(writeCtx, websocket.MessageText, data)
}

// SendPayload is the convenience path used throughout the core.
func (c *Client) SendPayload(ctx context.Context, t MessageType, id string, payload any) error {
	env, err := c.codec.NewMsg(t, id, payload)
	if err != nil {
		return err
	}
	return c.Send(ctx, env)
}

// PingPong keeps intermediaries from idling the socket out. It runs until ctx
// ends and is safe to call on a client that is reconnecting.
func (c *Client) PingPong(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = DefaultHeartbeatInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.mu.RLock()
			conn := c.conn
			c.mu.RUnlock()
			if conn == nil {
				continue
			}
			pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			if err := conn.Ping(pingCtx); err != nil && ctx.Err() == nil {
				c.opts.Logger.Debug("ping failed", "err", err)
			}
			cancel()
		}
	}
}

// HeartbeatInterval exposes the configured cadence so the core can pace
// heartbeat frames without duplicating the default.
func (c *Client) HeartbeatInterval() time.Duration { return c.opts.HeartbeatInterval }

func jitter(d time.Duration) time.Duration {
	if d <= 0 {
		return backoffMin
	}
	// Deterministic 75–125% spread; avoids thundering-herd reconnects without
	// pulling in math/rand global state.
	spread := int64(d) / 4
	if spread < 1 {
		return d
	}
	step := int64(time.Now().UnixNano()) % (2 * spread)
	return d - time.Duration(spread) + time.Duration(step)
}
