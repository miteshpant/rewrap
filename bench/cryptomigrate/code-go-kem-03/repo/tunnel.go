package tunnel

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
)

// Endpoint is one side of a session: others derive a session key with it.
type Endpoint struct{ key *ecdh.PrivateKey }

// NewEndpoint makes a new key pair.
func NewEndpoint() (*Endpoint, error) {
	k, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Endpoint{key: k}, nil
}

// PublicKey is the public key to send to the other side.
func (p *Endpoint) PublicKey() []byte { return p.key.PublicKey().Bytes() }

// Open derives a fresh session key for the holder of peer, and the
// message that lets it derive the same key.
func Open(peer []byte) (key, msg []byte, err error) {
	pk, err := ecdh.P384().NewPublicKey(peer)
	if err != nil {
		return nil, nil, err
	}
	eph, err := ecdh.P384().GenerateKey(rand.Reader)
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

// Accept derives the session key from a message made by Open.
func (p *Endpoint) Accept(msg []byte) ([]byte, error) {
	pk, err := ecdh.P384().NewPublicKey(msg)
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
