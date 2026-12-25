package dek

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
)

// Custodian can open secrets sealed to its public key.
type Custodian struct{ key *rsa.PrivateKey }

// NewCustodian makes a new key pair.
func NewCustodian() (*Custodian, error) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	return &Custodian{key: k}, nil
}

// PublicKey is the public key senders seal to.
func (r *Custodian) PublicKey() []byte {
	b, _ := x509.MarshalPKIXPublicKey(&r.key.PublicKey)
	return b
}

// WrapDEK seals a secret (up to 64 bytes) to a public key from PublicKey.
func WrapDEK(pub, secret []byte) ([]byte, error) {
	k, err := x509.ParsePKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	rk, ok := k.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("not an RSA public key")
	}
	return rsa.EncryptOAEP(sha256.New(), rand.Reader, rk, secret, nil)
}

// UnwrapDEK opens what WrapDEK sealed.
func (r *Custodian) UnwrapDEK(blob []byte) ([]byte, error) {
	return rsa.DecryptOAEP(sha256.New(), rand.Reader, r.key, blob, nil)
}
