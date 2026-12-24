package agree

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
)

// Side is one side of a session: others derive a session key with it.
type Side struct{ key *ecdh.PrivateKey }

// NewSide makes a new key pair.
func NewSide() (*Side, error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Side{key: k}, nil
}

// PublicKey is the public key to send to the other side.
func (p *Side) PublicKey() []byte { return p.key.PublicKey().Bytes() }

// Derive derives a fresh session key for the holder of peer, and the
// message that lets it derive the same key.
func Derive(peer []byte) (key, msg []byte, err error) {
	pk, err := ecdh.X25519().NewPublicKey(peer)
	if err != nil {
		return nil, nil, err
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	shared, err := eph.ECDH(pk)
	if err != nil {
		return nil, nil, err
	}
	k := sha256.Sum256(shared)
	return k[:], eph.PublicKey().Bytes(), nil
}

// Accept derives the session key from a message made by Derive.
func (p *Side) Accept(msg []byte) ([]byte, error) {
	pk, err := ecdh.X25519().NewPublicKey(msg)
	if err != nil {
		return nil, err
	}
	shared, err := p.key.ECDH(pk)
	if err != nil {
		return nil, err
	}
	k := sha256.Sum256(shared)
	return k[:], nil
}
