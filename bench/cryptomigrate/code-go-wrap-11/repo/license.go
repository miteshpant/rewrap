package license

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"errors"
)

// Vendor can open secrets sealed to its public key.
type Vendor struct{ key *rsa.PrivateKey }

// NewVendor makes a new key pair.
func NewVendor() (*Vendor, error) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	return &Vendor{key: k}, nil
}

// PublicKey is the public key senders seal to.
func (r *Vendor) PublicKey() []byte {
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
	return rsa.EncryptOAEP(sha1.New(), rand.Reader, rk, secret, nil)
}

// Unwrap opens what Wrap sealed.
func (r *Vendor) Unwrap(blob []byte) ([]byte, error) {
	return rsa.DecryptOAEP(sha1.New(), rand.Reader, r.key, blob, nil)
}
