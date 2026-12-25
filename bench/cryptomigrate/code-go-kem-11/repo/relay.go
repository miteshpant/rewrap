package relay

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
)

// Hop is one side of a session: others derive a session key with it.
type Hop struct{ key *ecdh.PrivateKey }

// NewHop makes a new key pair.
func NewHop() (*Hop, error) {
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Hop{key: k}, nil
}

// PublicKey is the public key to send to the other side.
func (p *Hop) PublicKey() []byte { return p.key.PublicKey().Bytes() }

// Forward derives a fresh session key for the holder of peer, and the
// message that lets it derive the same key.
func Forward(peer []byte) (key, msg []byte, err error) {
	pk, err := ecdh.P256().NewPublicKey(peer)
	if err != nil {
		return nil, nil, err
	}
	eph, err := ecdh.P256().GenerateKey(rand.Reader)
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

// Unwrap derives the session key from a message made by Forward.
func (p *Hop) Unwrap(msg []byte) ([]byte, error) {
	pk, err := ecdh.P256().NewPublicKey(msg)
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
