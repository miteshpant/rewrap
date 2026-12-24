package pairing

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
)

// Device is one side of a session: others derive a session key with it.
type Device struct{ key *ecdh.PrivateKey }

// NewDevice makes a new key pair.
func NewDevice() (*Device, error) {
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Device{key: k}, nil
}

// PublicKey is the public key to send to the other side.
func (p *Device) PublicKey() []byte { return p.key.PublicKey().Bytes() }

// Pair derives a fresh session key for the holder of peer, and the
// message that lets it derive the same key.
func Pair(peer []byte) (key, msg []byte, err error) {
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

// Complete derives the session key from a message made by Pair.
func (p *Device) Complete(msg []byte) ([]byte, error) {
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
