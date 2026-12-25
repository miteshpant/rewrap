package tokens

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
)

// Issuer can open secrets sealed to its public key.
type Issuer struct{ key *rsa.PrivateKey }

// NewIssuer makes a new key pair.
func NewIssuer() (*Issuer, error) {
	k, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		return nil, err
	}
	return &Issuer{key: k}, nil
}

// PublicKey is the public key senders seal to.
func (r *Issuer) PublicKey() []byte {
	b, _ := x509.MarshalPKIXPublicKey(&r.key.PublicKey)
	return b
}

// Encrypt seals a secret (up to 64 bytes) to a public key from PublicKey.
func Encrypt(pub, secret []byte) ([]byte, error) {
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

// Decrypt opens what Encrypt sealed.
func (r *Issuer) Decrypt(blob []byte) ([]byte, error) {
	return rsa.DecryptOAEP(sha256.New(), rand.Reader, r.key, blob, nil)
}
