package archive

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
)

// Reader can open secrets sealed to its public key.
type Reader struct{ key *rsa.PrivateKey }

// NewReader makes a new key pair.
func NewReader() (*Reader, error) {
	k, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return nil, err
	}
	return &Reader{key: k}, nil
}

// PublicKey is the public key senders seal to.
func (r *Reader) PublicKey() []byte {
	return x509.MarshalPKCS1PublicKey(&r.key.PublicKey)
}

// Encrypt seals a secret (up to 64 bytes) to a public key from PublicKey.
func Encrypt(pub, secret []byte) ([]byte, error) {
	rk, err := x509.ParsePKCS1PublicKey(pub)
	if err != nil {
		return nil, err
	}
	return rsa.EncryptOAEP(sha256.New(), rand.Reader, rk, secret, nil)
}

// Decrypt opens what Encrypt sealed.
func (r *Reader) Decrypt(blob []byte) ([]byte, error) {
	return rsa.DecryptOAEP(sha256.New(), rand.Reader, r.key, blob, nil)
}
