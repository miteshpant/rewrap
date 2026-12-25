package manifest

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
)

// Publisher signs release manifests with a hybrid of Ed25519 and
// ML-DSA-65 (Go 1.27 or later). A signature is valid only if both halves
// verify, so it holds while either algorithm does.
type Publisher struct {
	ed ed25519.PrivateKey
	ml *mldsa.PrivateKey
}

// NewPublisher makes a new key pair.
func NewPublisher() (*Publisher, error) {
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ml, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, err
	}
	return &Publisher{ed: ed, ml: ml}, nil
}

// Public is the key verifiers use: Ed25519 then ML-DSA-65.
func (s *Publisher) Public() []byte {
	return append(append([]byte{}, s.ed.Public().(ed25519.PublicKey)...), s.ml.PublicKey().Bytes()...)
}

// SignManifest signs a message with both keys.
func (s *Publisher) SignManifest(message []byte) ([]byte, error) {
	m, err := s.ml.Sign(rand.Reader, message, nil)
	if err != nil {
		return nil, err
	}
	return append(ed25519.Sign(s.ed, message), m...), nil
}

// VerifyManifest reports whether both halves of signature are valid.
func VerifyManifest(public, message, signature []byte) bool {
	p := mldsa.MLDSA65()
	if len(public) != ed25519.PublicKeySize+p.PublicKeySize() || len(signature) != ed25519.SignatureSize+p.SignatureSize() {
		return false
	}
	pk, err := mldsa.NewPublicKey(p, public[ed25519.PublicKeySize:])
	if err != nil {
		return false
	}
	return ed25519.Verify(public[:ed25519.PublicKeySize], message, signature[:ed25519.SignatureSize]) &&
		mldsa.Verify(pk, message, signature[ed25519.SignatureSize:], nil) == nil
}
