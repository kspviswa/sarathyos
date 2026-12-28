package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"sarathyos/sc/internal/audit"
	"sarathyos/sc/internal/config"
	"sarathyos/sc/internal/identity"
	"sarathyos/sc/internal/protocol"
)

// This file joins a gateway from the local page (docs/PROTOCOL.md section 3.3).
// It asks the same question as 'sc pair': only a person who has seen both codes
// can say that this is the right gateway.

// Pairing phases as the page sees them.
const (
	pairIdle    = "idle"
	pairWaiting = "waiting"
	pairConfirm = "confirm"
	pairFailed  = "failed"
	pairPaired  = "paired"

	pairWait = time.Hour
)

// pairing is the attempt in progress. Guarded by daemon.mu.
type pairing struct {
	phase, gateway, code, note string
	key                        string
	cancel                     context.CancelFunc
	attempt                    int
}

// Pairing says how joining a gateway is going.
func (d *daemon) Pairing() map[string]any {
	paired := d.id.Paired()
	cfg := d.config()
	d.mu.Lock()
	defer d.mu.Unlock()
	p := d.pairing
	phase, gateway := p.phase, p.gateway
	if phase == "" {
		phase = pairIdle
	}
	if paired {
		phase = pairPaired
	}
	if gateway == "" && cfg.Gateway.URL != config.DefaultGatewayURL {
		gateway = cfg.Gateway.URL
	}
	return map[string]any{"phase": phase, "gateway": gateway, "code": p.code, "note": p.note}
}

// StartPairing asks a gateway to accept this node and returns at once.
func (d *daemon) StartPairing(gateway string) error {
	if d.id.Paired() {
		return errors.New("already paired; unpair first")
	}
	gateway = strings.TrimSpace(gateway)
	if gateway == "" {
		return errors.New("enter the gateway's address, for example wss://sarathy.example/ws/sc")
	}
	cfg := d.config()
	// An address in config.yaml wins at every connection, so pairing with another
	// would seem to work and then connect somewhere else.
	if cfg.Gateway.URL != config.DefaultGatewayURL && gateway != cfg.Gateway.URL {
		return fmt.Errorf("config.yaml sets the gateway to %s; use that address or change it there", cfg.Gateway.URL)
	}
	cfg.Gateway.URL = gateway
	if err := cfg.CheckGateway(); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), pairWait)
	d.mu.Lock()
	if d.pairing.cancel != nil {
		d.pairing.cancel()
	}
	attempt := d.pairing.attempt + 1
	d.pairing = pairing{phase: pairWaiting, gateway: gateway, cancel: cancel, attempt: attempt}
	d.mu.Unlock()
	_ = d.aud.Record(audit.Entry{
		Action: audit.ActionPairRequest, Outcome: audit.OutcomeOK, Actor: "owner", Detail: "asked to join " + gateway,
	})

	// Only the newest attempt may change what the page shows.
	update := func(change func(p *pairing)) {
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.pairing.attempt == attempt && d.pairing.phase == pairWaiting {
			change(&d.pairing)
		}
	}
	go func() {
		defer cancel()
		key, code, err := joinGateway(ctx, d.id, d.codec, cfg,
			func(code string) { update(func(p *pairing) { p.code, p.note = code, "" }) },
			func(err error) { update(func(p *pairing) { p.note = "Trying again: " + err.Error() }) })
		update(func(p *pairing) {
			switch {
			case key != "":
				p.phase, p.key, p.code, p.note = pairConfirm, key, code, ""
			case ctx.Err() != nil:
				p.phase, p.code, p.note = pairFailed, "", "The gateway did not accept this Mac in time. Start again to keep waiting."
			default:
				p.phase, p.code, p.note = pairFailed, "", err.Error()
			}
		})
	}()
	return nil
}

// ConfirmPairing takes the owner's answer. The code comes along so that an answer
// about an earlier attempt cannot trust a later one.
func (d *daemon) ConfirmPairing(code string, same bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	p := &d.pairing
	if p.phase != pairConfirm || code != p.code {
		return errors.New("there is no such code to confirm; it may have been replaced")
	}
	if !same {
		p.phase, p.key, p.code = pairFailed, "", ""
		p.note = "Not paired. If the codes differed, something is between this machine and the gateway. " +
			"Remove this node in the dashboard."
		return d.aud.Record(audit.Entry{
			Action: audit.ActionPairResult, Outcome: audit.OutcomeBlocked, Actor: "owner", Detail: "the owner said the codes differ",
		})
	}
	if err := d.id.Trust(p.key, p.gateway); err != nil {
		return err
	}
	p.phase, p.key, p.code, p.note = pairIdle, "", "", ""
	return nil
}

// CancelPairing stops asking.
func (d *daemon) CancelPairing() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.pairing.cancel != nil {
		d.pairing.cancel()
	}
	d.pairing = pairing{attempt: d.pairing.attempt + 1}
}

// joinGateway keeps logging in until the gateway accepts this node, refuses it, or
// ctx ends. The key it returns is not trusted yet.
func joinGateway(
	ctx context.Context, id *identity.Identity, codec *protocol.Codec, cfg config.Config,
	onCode func(string), onRetry func(error),
) (key, code string, err error) {
	lastErr := ""
	for {
		err = protocol.LoginOnce(ctx, codec, cfg.Gateway.URL, cfg.Gateway.DialTimeout.D(),
			func(ctx context.Context, io protocol.FrameIO) error {
				var err error
				key, code, err = id.Pair(ctx, io, hello(cfg, "pairing-"+protocol.RandomToken(8)), onCode)
				return err
			})
		if key != "" {
			return key, code, nil // accepted, whatever happened to the socket afterwards
		}
		if ctx.Err() != nil {
			return "", "", ctx.Err()
		}
		if errors.As(err, new(protocol.ErrRefused)) || id.Paired() {
			return "", "", err
		}
		if err != nil && err.Error() != lastErr {
			lastErr = err.Error()
			onRetry(err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(2 * time.Second):
		}
	}
}
