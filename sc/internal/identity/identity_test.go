package identity

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"sarathyos/sc/internal/keyring"
	"sarathyos/sc/internal/protocol"
)

// dead is a gateway that hangs up after reading the hello.
type dead struct{ hello protocol.AuthHelloPayload }

func (d *dead) Send(_ context.Context, _ protocol.MessageType, p any) error {
	d.hello, _ = p.(protocol.AuthHelloPayload)
	return nil
}
func (d *dead) Recv(context.Context) (protocol.Envelope, error) {
	return protocol.Envelope{}, errors.New("hung up")
}

func paired(t *testing.T) (*Identity, *keyring.Store) {
	t.Helper()
	keys := keyring.NewMemory()
	id := New("n", keys)
	if err := id.Trust(protocol.NewNonce(), "wss://gw/ws/sc"); err != nil {
		t.Fatal(err)
	}
	return id, keys
}

// If the statement were dropped before the gateway saw it, the node would be
// locked out after a rotation interrupted by a bad connection.
func TestRotationStatementSurvivesAFailedLogin(t *testing.T) {
	id, _ := paired(t)
	first := &dead{}
	_ = id.Login(context.Background(), first, protocol.AuthHelloPayload{})
	if err := id.Rotate(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		d := &dead{}
		if err := id.Login(context.Background(), d, protocol.AuthHelloPayload{}); err == nil {
			t.Fatal("login succeeded without a gateway")
		}
		if d.hello.PublicKey == first.hello.PublicKey ||
			!protocol.VerifyRotation(d.hello.RotatedFrom, protocol.RoleNode, "n", first.hello.PublicKey, d.hello.PublicKey) {
			t.Fatalf("attempt %d: hello = %+v", i, d.hello)
		}
	}
	if err := id.Rotate(); err == nil {
		t.Error("rotating again now would lose the only statement the gateway can check")
	}
}

func TestForgetLeavesNothingToRecogniseTheNodeBy(t *testing.T) {
	id, keys := paired(t)
	_ = id.Login(context.Background(), &dead{}, protocol.AuthHelloPayload{})
	if err := id.Forget(); err != nil {
		t.Fatal(err)
	}
	if id.Paired() || len(keys.Names()) != 0 {
		t.Fatalf("left behind: %v", keys.Names())
	}
}

func TestADamagedKeyIsReportedNotReplaced(t *testing.T) {
	id, keys := paired(t)
	raw, _ := json.Marshal(storedKey{Seed: "short"})
	_ = keys.Set(keyring.SecretNodeKey, string(raw))
	if err := id.Login(context.Background(), &dead{}, protocol.AuthHelloPayload{}); err == nil {
		t.Fatal("no error")
	}
	if got, _ := keys.Get(keyring.SecretNodeKey); got != string(raw) {
		t.Fatal("a new key was created silently, which would look like a different machine")
	}
}

func TestPairingNeverReplacesATrustedGateway(t *testing.T) {
	id, _ := paired(t)
	d := &dead{}
	if _, _, err := id.Pair(context.Background(), d, protocol.AuthHelloPayload{}, nil); err == nil || d.hello.PublicKey != "" {
		t.Fatal("a paired node started pairing again")
	}
}
