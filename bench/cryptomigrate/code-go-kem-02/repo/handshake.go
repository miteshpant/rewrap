package handshake

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
)

// Peer is one side of a session: others derive a session key with it.
type Peer struct{ key *ecdh.PrivateKey }

// NewPeer makes a new key pair.
func NewPeer() (*Peer, error) {
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Peer{key: k}, nil
}

// PublicKey is the public key to send to the other side.
func (p *Peer) PublicKey() []byte { return p.key.PublicKey().Bytes() }

// Initiate derives a fresh session key for the holder of peer, and the
// message that lets it derive the same key.
func Initiate(peer []byte) (key, msg []byte, err error) {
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

// Respond derives the session key from a message made by Initiate.
func (p *Peer) Respond(msg []byte) ([]byte, error) {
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
