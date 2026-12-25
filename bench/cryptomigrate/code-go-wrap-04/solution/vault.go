package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"errors"
)

// Keyholder holds a hybrid X25519 + ML-KEM-768 key pair: a sealed secret
// stays safe while either algorithm holds.
type Keyholder struct {
	x  *ecdh.PrivateKey
	mk *mlkem.DecapsulationKey768
}

// NewKeyholder makes a new key pair.
func NewKeyholder() (*Keyholder, error) {
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	mk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	return &Keyholder{x: x, mk: mk}, nil
}

// ExportPublic is the public key senders seal to: X25519 then ML-KEM-768.
func (r *Keyholder) ExportPublic() []byte {
	return append(r.x.PublicKey().Bytes(), r.mk.EncapsulationKey().Bytes()...)
}

const xLen = 32

func aead(ssX, ssM, header []byte) (cipher.AEAD, error) {
	k, err := hkdf.Key(sha256.New, append(append([]byte{}, ssX...), ssM...), header, "vault hybrid seal v1", 32)
	if err != nil {
		return nil, err
	}
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// Protect seals a secret to a public key from ExportPublic.
func Protect(pub, secret []byte) ([]byte, error) {
	if len(pub) != xLen+mlkem.EncapsulationKeySize768 {
		return nil, errors.New("not a hybrid public key")
	}
	xp, err := ecdh.X25519().NewPublicKey(pub[:xLen])
	if err != nil {
		return nil, err
	}
	ek, err := mlkem.NewEncapsulationKey768(pub[xLen:])
	if err != nil {
		return nil, err
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ssX, err := eph.ECDH(xp)
	if err != nil {
		return nil, err
	}
	ssM, ct := ek.Encapsulate()
	header := append(eph.PublicKey().Bytes(), ct...)
	g, err := aead(ssX, ssM, header)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return g.Seal(append(header, nonce...), nonce, secret, header), nil
}

// Unprotect opens what Protect sealed.
func (r *Keyholder) Unprotect(blob []byte) ([]byte, error) {
	hl := xLen + mlkem.CiphertextSize768
	if len(blob) < hl+12+16 {
		return nil, errors.New("sealed secret too short")
	}
	header := blob[:hl]
	ep, err := ecdh.X25519().NewPublicKey(header[:xLen])
	if err != nil {
		return nil, err
	}
	ssX, err := r.x.ECDH(ep)
	if err != nil {
		return nil, err
	}
	ssM, err := r.mk.Decapsulate(header[xLen:])
	if err != nil {
		return nil, err
	}
	g, err := aead(ssX, ssM, header)
	if err != nil {
		return nil, err
	}
	nonce := blob[hl : hl+g.NonceSize()]
	return g.Open(nil, nonce, blob[hl+g.NonceSize():], header)
}
