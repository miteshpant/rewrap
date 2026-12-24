package link

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"errors"
)

// Node is one side of a session, with a hybrid X25519 + ML-KEM-768
// key pair: the session key stays safe while either algorithm holds.
type Node struct {
	x  *ecdh.PrivateKey
	mk *mlkem.DecapsulationKey768
}

// NewNode makes a new key pair.
func NewNode() (*Node, error) {
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	mk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	return &Node{x: x, mk: mk}, nil
}

// PublicKey is the public key to send to the other side.
func (p *Node) PublicKey() []byte {
	return append(p.x.PublicKey().Bytes(), p.mk.EncapsulationKey().Bytes()...)
}

const xLen = 32

func combine(ssX, ssM, msg []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, append(append([]byte{}, ssX...), ssM...), msg, "link hybrid session v1", 32)
}

// Connect derives a fresh session key for the holder of peer, and the
// message that lets it derive the same key.
func Connect(peer []byte) (key, msg []byte, err error) {
	if len(peer) != xLen+mlkem.EncapsulationKeySize768 {
		return nil, nil, errors.New("not a hybrid public key")
	}
	xp, err := ecdh.X25519().NewPublicKey(peer[:xLen])
	if err != nil {
		return nil, nil, err
	}
	ek, err := mlkem.NewEncapsulationKey768(peer[xLen:])
	if err != nil {
		return nil, nil, err
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	ssX, err := eph.ECDH(xp)
	if err != nil {
		return nil, nil, err
	}
	ssM, ct := ek.Encapsulate()
	msg = append(eph.PublicKey().Bytes(), ct...)
	key, err = combine(ssX, ssM, msg)
	return key, msg, err
}

// Receive derives the session key from a message made by Connect.
func (p *Node) Receive(msg []byte) ([]byte, error) {
	if len(msg) != xLen+mlkem.CiphertextSize768 {
		return nil, errors.New("bad session message")
	}
	ep, err := ecdh.X25519().NewPublicKey(msg[:xLen])
	if err != nil {
		return nil, err
	}
	ssX, err := p.x.ECDH(ep)
	if err != nil {
		return nil, err
	}
	ssM, err := p.mk.Decapsulate(msg[xLen:])
	if err != nil {
		return nil, err
	}
	return combine(ssX, ssM, msg)
}
