package backup

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"errors"
)

// Restorer can open secrets sealed to its public key.
type Restorer struct{ key *rsa.PrivateKey }

// NewRestorer makes a new key pair.
func NewRestorer() (*Restorer, error) {
	k, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return nil, err
	}
	return &Restorer{key: k}, nil
}

// PublicKey is the public key senders seal to.
func (r *Restorer) PublicKey() []byte {
	b, _ := x509.MarshalPKIXPublicKey(&r.key.PublicKey)
	return b
}

// SealKey seals a secret (up to 64 bytes) to a public key from PublicKey.
func SealKey(pub, secret []byte) ([]byte, error) {
	k, err := x509.ParsePKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	rk, ok := k.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("not an RSA public key")
	}
	return rsa.EncryptOAEP(sha512.New(), rand.Reader, rk, secret, nil)
}

// OpenKey opens what SealKey sealed.
func (r *Restorer) OpenKey(blob []byte) ([]byte, error) {
	return rsa.DecryptOAEP(sha512.New(), rand.Reader, r.key, blob, nil)
}
