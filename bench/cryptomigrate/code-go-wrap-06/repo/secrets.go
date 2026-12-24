package secrets

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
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

// Public is the public key senders seal to.
func (r *Recipient) Public() []byte {
	return x509.MarshalPKCS1PublicKey(&r.key.PublicKey)
}

// Wrap seals a secret (up to 64 bytes) to a public key from Public.
func Wrap(pub, secret []byte) ([]byte, error) {
	rk, err := x509.ParsePKCS1PublicKey(pub)
	if err != nil {
		return nil, err
	}
	return rsa.EncryptPKCS1v15(rand.Reader, rk, secret)
}

// Unwrap opens what Wrap sealed.
func (r *Recipient) Unwrap(blob []byte) ([]byte, error) {
	return rsa.DecryptPKCS1v15(rand.Reader, r.key, blob)
}
