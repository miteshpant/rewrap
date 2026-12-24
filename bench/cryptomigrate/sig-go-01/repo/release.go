package release

import (
	"crypto/ed25519"
	"crypto/rand"
)

// Signer signs release manifests.
type Signer struct{ key ed25519.PrivateKey }

// NewSigner makes a new key.
func NewSigner() (*Signer, error) {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	return &Signer{key: k}, err
}

// PublicKey is the key verifiers use.
func (s *Signer) PublicKey() []byte { return s.key.Public().(ed25519.PublicKey) }

// Sign signs a message.
func (s *Signer) Sign(message []byte) ([]byte, error) { return ed25519.Sign(s.key, message), nil }

// Verify reports whether signature is valid for message under public.
func Verify(public, message, signature []byte) bool {
	return len(public) == ed25519.PublicKeySize && ed25519.Verify(public, message, signature)
}
