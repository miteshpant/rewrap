package manifest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
)

// Publisher signs release manifests.
type Publisher struct{ key *ecdsa.PrivateKey }

// NewPublisher makes a new key.
func NewPublisher() (*Publisher, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return &Publisher{key: k}, err
}

// Public is the key verifiers use.
func (s *Publisher) Public() []byte {
	b, _ := x509.MarshalPKIXPublicKey(&s.key.PublicKey)
	return b
}

// SignManifest signs a message.
func (s *Publisher) SignManifest(message []byte) ([]byte, error) {
	h := sha256.Sum256(message)
	return ecdsa.SignASN1(rand.Reader, s.key, h[:])
}

// VerifyManifest reports whether signature is valid for message under public.
func VerifyManifest(public, message, signature []byte) bool {
	k, err := x509.ParsePKIXPublicKey(public)
	if err != nil {
		return false
	}
	pk, ok := k.(*ecdsa.PublicKey)
	if !ok {
		return false
	}
	h := sha256.Sum256(message)
	return ecdsa.VerifyASN1(pk, h[:], signature)
}
