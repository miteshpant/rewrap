package transport

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
)

// Receiver can open secrets sealed to its public key.
type Receiver struct{ key *rsa.PrivateKey }

// NewReceiver makes a new key pair.
func NewReceiver() (*Receiver, error) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	return &Receiver{key: k}, nil
}

// PublicKey is the public key senders seal to.
func (r *Receiver) PublicKey() []byte {
	b, _ := x509.MarshalPKIXPublicKey(&r.key.PublicKey)
	return b
}

// Seal seals a secret (up to 64 bytes) to a public key from PublicKey.
func Seal(pub, secret []byte) ([]byte, error) {
	k, err := x509.ParsePKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	rk, ok := k.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("not an RSA public key")
	}
	return rsa.EncryptPKCS1v15(rand.Reader, rk, secret)
}

// Open opens what Seal sealed.
func (r *Receiver) Open(blob []byte) ([]byte, error) {
	return rsa.DecryptPKCS1v15(rand.Reader, r.key, blob)
}
