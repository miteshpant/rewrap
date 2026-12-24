package payroll

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
)

// Department can open secrets sealed to its public key.
type Department struct{ key *rsa.PrivateKey }

// NewDepartment makes a new key pair.
func NewDepartment() (*Department, error) {
	k, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		return nil, err
	}
	return &Department{key: k}, nil
}

// PublicKey is the public key senders seal to.
func (r *Department) PublicKey() []byte {
	b, _ := x509.MarshalPKIXPublicKey(&r.key.PublicKey)
	return b
}

// Protect seals a secret (up to 64 bytes) to a public key from PublicKey.
func Protect(pub, secret []byte) ([]byte, error) {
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

// Unprotect opens what Protect sealed.
func (r *Department) Unprotect(blob []byte) ([]byte, error) {
	return rsa.DecryptOAEP(sha256.New(), rand.Reader, r.key, blob, nil)
}
