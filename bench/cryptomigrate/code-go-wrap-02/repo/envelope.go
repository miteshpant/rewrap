package envelope

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
)

// Owner can open secrets sealed to its public key.
type Owner struct{ key *rsa.PrivateKey }

// NewOwner makes a new key pair.
func NewOwner() (*Owner, error) {
	k, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return nil, err
	}
	return &Owner{key: k}, nil
}

// PublicKey is the public key senders seal to.
func (r *Owner) PublicKey() []byte {
	return x509.MarshalPKCS1PublicKey(&r.key.PublicKey)
}

// Seal seals a secret (up to 64 bytes) to a public key from PublicKey.
func Seal(pub, secret []byte) ([]byte, error) {
	rk, err := x509.ParsePKCS1PublicKey(pub)
	if err != nil {
		return nil, err
	}
	return rsa.EncryptOAEP(sha256.New(), rand.Reader, rk, secret, nil)
}

// Open opens what Seal sealed.
func (r *Owner) Open(blob []byte) ([]byte, error) {
	return rsa.DecryptOAEP(sha256.New(), rand.Reader, r.key, blob, nil)
}
