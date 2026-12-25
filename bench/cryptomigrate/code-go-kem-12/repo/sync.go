package sync

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
)

// Replica is one side of a session: others derive a session key with it.
type Replica struct{ key *ecdh.PrivateKey }

// NewReplica makes a new key pair.
func NewReplica() (*Replica, error) {
	k, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Replica{key: k}, nil
}

// PublicKey is the public key to send to the other side.
func (p *Replica) PublicKey() []byte { return p.key.PublicKey().Bytes() }

// Offer derives a fresh session key for the holder of peer, and the
// message that lets it derive the same key.
func Offer(peer []byte) (key, msg []byte, err error) {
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

// Take derives the session key from a message made by Offer.
func (p *Replica) Take(msg []byte) ([]byte, error) {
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
