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
	backoffMin     = 500 * time.Millisecond
	backoffMax     = 30 * time.Second
	backoffJitter  = 0.25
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
	connGen uint64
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
	c.connGen++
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
		err := c.session(ctx, handler)
		switch {
		case ctx.Err() != nil:
			return nil
		case c.isClosed():
			return nil
		case err != nil:
			c.mu.Lock()
			c.lastErr = err
			c.mu.Unlock()
			c.opts.Logger.Warn("sc link down", "err", err, "retry_in", backoff)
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
		case <-time.After(jitter(backoff)):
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

// session performs one dial + read loop.
func (c *Client) session(ctx context.Context, handler Handler) error {
	dialCtx, cancel := context.WithTimeout(ctx, c.opts.DialTimeout)
	defer cancel()

	conn, _, err := websocket.Dial(dialCtx, c.opts.URL, nil)
	if err != nil {
		return fmt.Errorf("dial %s: %w", c.opts.URL, err)
	}
	// 64KiB is plenty for this protocol; keep it bounded.
	conn.SetReadLimit(64 << 10)
	c.setConn(conn)
	defer func() {
		c.clearConn()
		_ = conn.Close(websocket.StatusNormalClosure, "")
		if c.opts.OnDisconnected != nil {
			c.opts.OnDisconnected()
		}
	}()

	c.opts.Logger.Info("sc linked", "url", c.opts.URL, "node", c.codec.Node())
	if c.opts.OnConnected != nil {
		if err := c.opts.OnConnected(ctx); err != nil {
			return fmt.Errorf("post-connect hook: %w", err)
		}
	}

	sessionCtx, cancelSession := context.WithCancel(ctx)
	defer cancelSession()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer cancelSession()
		c.readLoop(sessionCtx, conn, handler)
	}()
	wg.Wait()
	return ctx.Err()
}

func (c *Client) readLoop(ctx context.Context, conn *websocket.Conn, handler Handler) {
	for {
		if ctx.Err() != nil {
			return
		}
		typ, raw, err := conn.Read(ctx)
		if err != nil {
			if ctx.Err() == nil && !c.isClosed() {
				c.opts.Logger.Debug("sc read ended", "err", err)
			}
			return
		}
		if typ != websocket.MessageText {
			c.opts.Logger.Warn("dropping non-text frame", "type", typ)
			continue
		}
		env, err := c.codec.Decode(raw)
		if err != nil {
			// Spec 5.3: unknown/invalid type → drop + error reply, never execute.
			c.opts.Logger.Warn("dropping invalid frame", "err", err)
			c.replyError(ctx, raw, err)
			continue
		}
		if !c.codec.Registry().AcceptsInbound(env.Type) {
			c.opts.Logger.Warn("dropping out-of-direction frame", "type", env.Type)
			continue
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
	code := CodeInvalidArguments
	if errors.As(cause, new(ErrUnknownType)) {
		code = CodeInvalidArguments
	}
	if probe.Payload.CallID == "" {
		// Nothing to correlate: the spec says drop.
		return
	}
	env, err := c.codec.NewMsg(TypeToolResult, "re:"+probe.ID, ToolResultPayload{
		CallID: probe.Payload.CallID,
		OK:     false,
		Code:   code,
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
