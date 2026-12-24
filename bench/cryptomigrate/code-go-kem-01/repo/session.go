package session

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
)

// Party is one side of a session: others derive a session key with it.
type Party struct{ key *ecdh.PrivateKey }

// NewParty makes a new key pair.
func NewParty() (*Party, error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Party{key: k}, nil
}

// PublicKey is the public key to send to the other side.
func (p *Party) PublicKey() []byte { return p.key.PublicKey().Bytes() }

// Encapsulate derives a fresh session key for the holder of peer, and the
// message that lets it derive the same key.
func Encapsulate(peer []byte) (key, msg []byte, err error) {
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

// Decapsulate derives the session key from a message made by Encapsulate.
func (p *Party) Decapsulate(msg []byte) ([]byte, error) {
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
