package vault

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"errors"
)

// Keyholder can open secrets sealed to its public key.
type Keyholder struct{ key *rsa.PrivateKey }

// NewKeyholder makes a new key pair.
func NewKeyholder() (*Keyholder, error) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	return &Keyholder{key: k}, nil
}

// ExportPublic is the public key senders seal to.
func (r *Keyholder) ExportPublic() []byte {
	b, _ := x509.MarshalPKIXPublicKey(&r.key.PublicKey)
	return b
}

// Protect seals a secret (up to 64 bytes) to a public key from ExportPublic.
func Protect(pub, secret []byte) ([]byte, error) {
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

// Unprotect opens what Protect sealed.
func (r *Keyholder) Unprotect(blob []byte) ([]byte, error) {
	return rsa.DecryptOAEP(sha1.New(), rand.Reader, r.key, blob, nil)
}
