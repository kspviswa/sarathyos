package mockgateway

import (
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	"sarathyos/sc/internal/protocol"
)

// Knowing a node's name must not be enough to disturb it: not while it is away,
// and not after a person turned the stranger down.
func TestAStrangerCannotDisplaceAKnownNode(t *testing.T) {
	g, err := Start("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	reg, err := protocol.DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	login := func(seed byte) error {
		raw := make([]byte, ed25519.SeedSize)
		raw[0] = seed
		l := protocol.Login{
			Node: "mac", Key: ed25519.NewKeyFromSeed(raw),
			Hello: protocol.AuthHelloPayload{BootID: "b", Version: "test"},
		}
		err := protocol.LoginOnce(context.Background(), protocol.NewCodec(reg, "mac"), g.URL(), 5*time.Second,
			func(ctx context.Context, io protocol.FrameIO) error { _, err := l.Run(ctx, io); return err })
		// The next login must not race this connection's cleanup.
		g.Wait(5*time.Second, func() bool {
			g.mu.Lock()
			defer g.mu.Unlock()
			return g.sessions["mac"] == nil
		})
		return err
	}
	const owner, stranger = 1, 2

	_ = login(owner)
	if err := g.SetStatus("mac", protocol.StatusAccepted); err != nil {
		t.Fatal(err)
	}
	if login(stranger) == nil {
		t.Fatal("a new key was accepted under a known name")
	}
	if err := login(owner); err != nil {
		t.Fatalf("a stranger displaced the accepted node: %v", err)
	}
	_ = login(stranger)
	if err := g.SetStatus("mac", protocol.StatusRejected); err != nil {
		t.Fatal(err)
	}
	if err := login(owner); err != nil {
		t.Fatalf("rejecting the stranger also rejected the node: %v", err)
	}
	// A reinstalled machine takes over only once a person accepts it.
	_ = login(stranger)
	if err := g.SetStatus("mac", protocol.StatusAccepted); err != nil {
		t.Fatal(err)
	}
	if err := login(stranger); err != nil {
		t.Fatal(err)
	}
	if login(owner) == nil {
		t.Fatal("the replaced key still works")
	}
}
