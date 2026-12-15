package rwp

import (
	"crypto/rand"

	"github.com/miteshpant/rewrap/pkg/kem"
)

// KEMRecipient wraps data keys to a KEM public key.
type KEMRecipient struct {
	Scheme kem.Scheme
	KID    string
	Public []byte
}

// KEMIdentity unwraps data keys with a KEM private key.
type KEMIdentity struct {
	Scheme  kem.Scheme
	KID     string
	Private []byte
}

func wrapAAD(typ string) []byte { return []byte("rewrap/v1/wrap/" + typ) }

// Wrap implements Wrapper. The KEM shared secret is fresh for every wrap, so
// a fixed all-zero nonce is safe.
func (k *KEMRecipient) Wrap(dek []byte) (Recipient, error) {
	if err := checkFIPS(); err != nil {
		return Recipient{}, err
	}
	ss, enc, err := k.Scheme.Encapsulate(rand.Reader, k.Public)
	if err != nil {
		return Recipient{}, err
	}
	//rewrap:ignore go-static-nonce the key is a fresh KEM shared secret used for exactly one message
	wrapped := newAEAD(ss).Seal(nil, make([]byte, 12), dek, wrapAAD(k.Scheme.Name()))
	return Recipient{Type: k.Scheme.Name(), KID: k.KID, Enc: enc, Wrapped: wrapped}, nil
}

// Unwrap implements Unwrapper.
func (k *KEMIdentity) Unwrap(r Recipient) ([]byte, error) {
	if err := checkFIPS(); err != nil {
		return nil, err
	}
	if r.Type != k.Scheme.Name() || (k.KID != "" && r.KID != "" && r.KID != k.KID) {
		return nil, ErrNotForMe
	}
	ss, err := k.Scheme.Decapsulate(k.Private, r.Enc)
	if err != nil {
		return nil, ErrNotForMe
	}
	dek, err := newAEAD(ss).Open(nil, make([]byte, 12), r.Wrapped, wrapAAD(r.Type))
	if err != nil || len(dek) != dekSize {
		return nil, ErrNotForMe
	}
	return dek, nil
}
