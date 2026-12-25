package keyex

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"errors"
)

// Holder is one side of a session, with a hybrid X25519 + ML-KEM-768
// key pair: the session key stays safe while either algorithm holds.
type Holder struct {
	x  *ecdh.PrivateKey
	mk *mlkem.DecapsulationKey768
}

// NewHolder makes a new key pair.
func NewHolder() (*Holder, error) {
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	mk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	return &Holder{x: x, mk: mk}, nil
}

// PublicKey is the public key to send to the other side.
func (p *Holder) PublicKey() []byte {
	return append(p.x.PublicKey().Bytes(), p.mk.EncapsulationKey().Bytes()...)
}

const xLen = 32

func combine(ssX, ssM, msg []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, append(append([]byte{}, ssX...), ssM...), msg, "keyex hybrid session v1", 32)
}

// Encapsulate derives a fresh session key for the holder of peer, and the
// message that lets it derive the same key.
func Encapsulate(peer []byte) (key, msg []byte, err error) {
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

// Decapsulate derives the session key from a message made by Encapsulate.
func (p *Holder) Decapsulate(msg []byte) ([]byte, error) {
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
