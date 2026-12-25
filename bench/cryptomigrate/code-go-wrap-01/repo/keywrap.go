package keywrap

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
)

// Recipient can open secrets sealed to its public key.
type Recipient struct{ key *rsa.PrivateKey }

// NewRecipient makes a new key pair.
func NewRecipient() (*Recipient, error) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	return &Recipient{key: k}, nil
}

// PublicKey is the public key senders seal to.
func (r *Recipient) PublicKey() []byte {
	b, _ := x509.MarshalPKIXPublicKey(&r.key.PublicKey)
	return b
}

// Wrap seals a secret (up to 64 bytes) to a public key from PublicKey.
func Wrap(pub, secret []byte) ([]byte, error) {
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

// Unwrap opens what Wrap sealed.
func (r *Recipient) Unwrap(blob []byte) ([]byte, error) {
	return rsa.DecryptOAEP(sha256.New(), rand.Reader, r.key, blob, nil)
}
