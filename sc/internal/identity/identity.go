// Package identity is who this node is and which gateway it trusts
// (docs/PROTOCOL.md section 3). It owns the key lifecycle: creation, pinning the
// gateway, rotation and unpairing. Private keys stay in the keyring.
package identity

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"sarathyos/sc/internal/keyring"
	"sarathyos/sc/internal/protocol"
)

// Identity reads and writes the node's key material.
type Identity struct {
	node string
	keys *keyring.Store
}

// New wraps a keyring for the node with this id.
func New(node string, keys *keyring.Store) *Identity { return &Identity{node: node, keys: keys} }

// storedKey is one keyring entry so a rotation replaces the key and its handover
// together; a crash between two writes would strand the node.
type storedKey struct {
	Seed     string             `json:"seed"`
	Rotation *protocol.Rotation `json:"rotated_from,omitempty"`
}

// key returns the node key, creating it on first use.
func (i *Identity) key() (ed25519.PrivateKey, *protocol.Rotation, error) {
	raw, err := i.keys.Get(keyring.SecretNodeKey)
	if errors.Is(err, keyring.ErrNotFound) {
		_, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			return nil, nil, fmt.Errorf("create the node key: %w", err)
		}
		return priv, nil, i.save(priv, nil)
	}
	if err != nil {
		return nil, nil, err
	}
	var s storedKey
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		return nil, nil, errors.New("the node key in the keyring is unreadable; run 'sc unpair' and pair again")
	}
	seed, err := base64.StdEncoding.DecodeString(s.Seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, nil, errors.New("the node key in the keyring is damaged; run 'sc unpair' and pair again")
	}
	return ed25519.NewKeyFromSeed(seed), s.Rotation, nil
}

func (i *Identity) save(k ed25519.PrivateKey, r *protocol.Rotation) error {
	raw, err := json.Marshal(storedKey{Seed: base64.StdEncoding.EncodeToString(k.Seed()), Rotation: r})
	if err != nil {
		return err
	}
	return i.keys.Set(keyring.SecretNodeKey, string(raw))
}

// Paired reports whether this node has a gateway it trusts.
func (i *Identity) Paired() bool { return i.keys.Has(keyring.SecretGatewayKey) }

// Reload picks up a pairing made by another process.
func (i *Identity) Reload() error { return i.keys.Reload() }

// GatewayURL is the address the node was paired at.
func (i *Identity) GatewayURL() string { return i.keys.GetDefault(keyring.SecretGatewayURL, "") }

// Trust pins a gateway. Called only once a person has confirmed the pairing code.
func (i *Identity) Trust(gatewayKey, url string) error {
	if _, err := protocol.DecodeKey(gatewayKey); err != nil {
		return err
	}
	// The URL goes first: the key is what makes the node count as paired.
	if err := i.keys.Set(keyring.SecretGatewayURL, url); err != nil {
		return err
	}
	return i.keys.Set(keyring.SecretGatewayKey, gatewayKey)
}

// Forget drops the gateway and the node's own key, so nothing the old gateway
// recorded can identify this node again.
func (i *Identity) Forget() error {
	for _, name := range []string{keyring.SecretGatewayKey, keyring.SecretGatewayURL, keyring.SecretNodeKey} {
		if err := i.keys.Delete(name); err != nil {
			return err
		}
	}
	return nil
}

// Rotate replaces the node key. The old key signs for the new one and the gateway
// checks that at the next login, so nobody has to accept the node again.
func (i *Identity) Rotate() error {
	old, pending, err := i.key()
	if err != nil {
		return err
	}
	if !i.Paired() {
		return errors.New("not paired: there is no gateway to rotate a key with")
	}
	if pending != nil {
		return errors.New("the last key change has not reached the gateway yet; connect once before rotating again")
	}
	_, next, err := ed25519.GenerateKey(nil)
	if err != nil {
		return fmt.Errorf("create the node key: %w", err)
	}
	from, to := protocol.PublicKey(old), protocol.PublicKey(next)
	return i.save(next, &protocol.Rotation{
		Key:       from,
		Signature: protocol.Sign(old, protocol.RotationStatement(protocol.RoleNode, i.node, from, to)),
	})
}

// Login authenticates to the pinned gateway.
func (i *Identity) Login(ctx context.Context, io protocol.FrameIO, hello protocol.AuthHelloPayload) error {
	pinned, err := i.keys.Get(keyring.SecretGatewayKey)
	if err != nil {
		return errors.New("not paired with a gateway; run 'sc pair'")
	}
	key, rotation, err := i.key()
	if err != nil {
		return err
	}
	hello.RotatedFrom = rotation
	seen, err := protocol.Login{Node: i.node, Key: key, Hello: hello, GatewayKey: pinned}.Run(ctx, io)
	if err != nil {
		return err
	}
	if seen != pinned {
		if err := i.keys.Set(keyring.SecretGatewayKey, seen); err != nil {
			return err
		}
	}
	if rotation != nil {
		return i.save(key, nil)
	}
	return nil
}

// Pair logs in to a gateway this node does not know yet and waits to be accepted.
// It returns the gateway's key and the code; the caller must have a person
// confirm the code before calling Trust.
func (i *Identity) Pair(
	ctx context.Context, io protocol.FrameIO, hello protocol.AuthHelloPayload, onCode func(string),
) (gatewayKey, code string, err error) {
	if i.Paired() {
		return "", "", errors.New("already paired; run 'sc unpair' first")
	}
	key, _, err := i.key()
	if err != nil {
		return "", "", err
	}
	gatewayKey, err = protocol.Login{Node: i.node, Key: key, Hello: hello, OnPending: onCode}.Run(ctx, io)
	if err != nil {
		return "", "", err
	}
	return gatewayKey, protocol.PairCode(i.node, protocol.PublicKey(key), gatewayKey), nil
}
