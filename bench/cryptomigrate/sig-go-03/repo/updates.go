package updates

import (
	"crypto/ed25519"
	"crypto/rand"
)

// Vendor signs release manifests.
type Vendor struct{ key ed25519.PrivateKey }

// NewVendor makes a new key.
func NewVendor() (*Vendor, error) {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	return &Vendor{key: k}, err
}

// PublicKey is the key verifiers use.
func (s *Vendor) PublicKey() []byte { return s.key.Public().(ed25519.PublicKey) }

// SignUpdate signs a message.
func (s *Vendor) SignUpdate(message []byte) ([]byte, error) { return ed25519.Sign(s.key, message), nil }

// VerifyUpdate reports whether signature is valid for message under public.
func VerifyUpdate(public, message, signature []byte) bool {
	return len(public) == ed25519.PublicKeySize && ed25519.Verify(public, message, signature)
}
