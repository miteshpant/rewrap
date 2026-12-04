// Package kem implements the key encapsulation schemes used to wrap data
// keys in RWP files.
//
// HybridX25519MLKEM768 combines classical X25519 with ML-KEM-768 (FIPS 203)
// so the wrapped key stays safe as long as EITHER scheme is unbroken. The
// combiner follows the structure of X-Wing (SHA3-256 over both shared
// secrets plus the classical ciphertext and public key) with a Rewrap
// domain-separation label. X25519 alone is provided so that legacy,
// quantum-vulnerable data can be represented and then upgraded.
//
// Only standard-library primitives are used: crypto/ecdh, crypto/mlkem and
// crypto/sha3. No primitive is implemented here.
package kem

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/sha3"
	"errors"
	"fmt"
	"io"
)

// Scheme is a key encapsulation mechanism producing a 32-byte shared secret.
type Scheme interface {
	Name() string
	PostQuantum() bool
	PublicKeySize() int
	PrivateKeySize() int
	EncapsulationSize() int
	GenerateKey(rand io.Reader) (pub, priv []byte, err error)
	PublicKey(priv []byte) ([]byte, error)
	Encapsulate(rand io.Reader, pub []byte) (sharedSecret, enc []byte, err error)
	Decapsulate(priv, enc []byte) (sharedSecret []byte, err error)
}

// Names of the supported schemes as they appear in RWP headers.
const (
	NameHybrid = "X25519MLKEM768"
	NameX25519 = "X25519"
)

// Lookup returns the scheme with the given RWP name.
func Lookup(name string) (Scheme, error) {
	switch name {
	case NameHybrid:
		return HybridX25519MLKEM768{}, nil
	case NameX25519:
		return X25519{}, nil
	}
	return nil, fmt.Errorf("kem: unknown scheme %q", name)
}

var errSize = errors.New("kem: wrong input size")

const (
	x25519Size   = 32
	mlkemSeed    = mlkem.SeedSize
	mlkemPubSize = mlkem.EncapsulationKeySize768
	mlkemCTSize  = mlkem.CiphertextSize768
)

// ---------------------------------------------------------------- hybrid

// HybridX25519MLKEM768 is X25519 combined with ML-KEM-768.
//
//	public key    = X25519 pub (32)  || ML-KEM-768 encapsulation key (1184)
//	private key   = X25519 priv (32) || ML-KEM-768 seed (64)
//	encapsulation = ephemeral X25519 pub (32) || ML-KEM-768 ciphertext (1088)
//	shared secret = SHA3-256(label || ss_mlkem || ss_x25519 || eph_x25519 || pk_x25519)
type HybridX25519MLKEM768 struct{}

const hybridLabel = "rewrap/v1/kem/X25519MLKEM768"

func (HybridX25519MLKEM768) Name() string           { return NameHybrid }
func (HybridX25519MLKEM768) PostQuantum() bool      { return true }
func (HybridX25519MLKEM768) PublicKeySize() int     { return x25519Size + mlkemPubSize }
func (HybridX25519MLKEM768) PrivateKeySize() int    { return x25519Size + mlkemSeed }
func (HybridX25519MLKEM768) EncapsulationSize() int { return x25519Size + mlkemCTSize }

func (HybridX25519MLKEM768) GenerateKey(rand io.Reader) ([]byte, []byte, error) {
	xk, err := ecdh.X25519().GenerateKey(rand)
	if err != nil {
		return nil, nil, err
	}
	seed := make([]byte, mlkemSeed)
	if _, err := io.ReadFull(rand, seed); err != nil {
		return nil, nil, err
	}
	dk, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		return nil, nil, err
	}
	pub := append(xk.PublicKey().Bytes(), dk.EncapsulationKey().Bytes()...)
	priv := append(xk.Bytes(), seed...)
	return pub, priv, nil
}

func (h HybridX25519MLKEM768) PublicKey(priv []byte) ([]byte, error) {
	xk, dk, err := h.splitPriv(priv)
	if err != nil {
		return nil, err
	}
	return append(xk.PublicKey().Bytes(), dk.EncapsulationKey().Bytes()...), nil
}

func (HybridX25519MLKEM768) splitPriv(priv []byte) (*ecdh.PrivateKey, *mlkem.DecapsulationKey768, error) {
	if len(priv) != x25519Size+mlkemSeed {
		return nil, nil, errSize
	}
	xk, err := ecdh.X25519().NewPrivateKey(priv[:x25519Size])
	if err != nil {
		return nil, nil, err
	}
	dk, err := mlkem.NewDecapsulationKey768(priv[x25519Size:])
	if err != nil {
		return nil, nil, err
	}
	return xk, dk, nil
}

func (HybridX25519MLKEM768) Encapsulate(rand io.Reader, pub []byte) ([]byte, []byte, error) {
	if len(pub) != x25519Size+mlkemPubSize {
		return nil, nil, errSize
	}
	xpub, err := ecdh.X25519().NewPublicKey(pub[:x25519Size])
	if err != nil {
		return nil, nil, err
	}
	ek, err := mlkem.NewEncapsulationKey768(pub[x25519Size:])
	if err != nil {
		return nil, nil, err
	}
	eph, err := ecdh.X25519().GenerateKey(rand)
	if err != nil {
		return nil, nil, err
	}
	ssX, err := eph.ECDH(xpub)
	if err != nil {
		return nil, nil, err
	}
	ssM, ctM := ek.Encapsulate()
	ephPub := eph.PublicKey().Bytes()
	ss := combine(hybridLabel, ssM, ssX, ephPub, pub[:x25519Size])
	return ss, append(ephPub, ctM...), nil
}

func (h HybridX25519MLKEM768) Decapsulate(priv, enc []byte) ([]byte, error) {
	if len(enc) != x25519Size+mlkemCTSize {
		return nil, errSize
	}
	xk, dk, err := h.splitPriv(priv)
	if err != nil {
		return nil, err
	}
	ephPub, err := ecdh.X25519().NewPublicKey(enc[:x25519Size])
	if err != nil {
		return nil, err
	}
	ssX, err := xk.ECDH(ephPub)
	if err != nil {
		return nil, err
	}
	ssM, err := dk.Decapsulate(enc[x25519Size:])
	if err != nil {
		return nil, err
	}
	return combine(hybridLabel, ssM, ssX, enc[:x25519Size], xk.PublicKey().Bytes()), nil
}

// ---------------------------------------------------------------- X25519

// X25519 is classical ephemeral-static X25519. It is quantum-vulnerable and
// exists so legacy data can be represented, scanned and upgraded.
type X25519 struct{}

const x25519Label = "rewrap/v1/kem/X25519"

func (X25519) Name() string           { return NameX25519 }
func (X25519) PostQuantum() bool      { return false }
func (X25519) PublicKeySize() int     { return x25519Size }
func (X25519) PrivateKeySize() int    { return x25519Size }
func (X25519) EncapsulationSize() int { return x25519Size }

func (X25519) GenerateKey(rand io.Reader) ([]byte, []byte, error) {
	k, err := ecdh.X25519().GenerateKey(rand)
	if err != nil {
		return nil, nil, err
	}
	return k.PublicKey().Bytes(), k.Bytes(), nil
}

func (X25519) PublicKey(priv []byte) ([]byte, error) {
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return k.PublicKey().Bytes(), nil
}

func (X25519) Encapsulate(rand io.Reader, pub []byte) ([]byte, []byte, error) {
	if len(pub) != x25519Size {
		return nil, nil, errSize
	}
	p, err := ecdh.X25519().NewPublicKey(pub)
	if err != nil {
		return nil, nil, err
	}
	eph, err := ecdh.X25519().GenerateKey(rand)
	if err != nil {
		return nil, nil, err
	}
	dh, err := eph.ECDH(p)
	if err != nil {
		return nil, nil, err
	}
	ephPub := eph.PublicKey().Bytes()
	return combine(x25519Label, dh, ephPub, pub), ephPub, nil
}

func (X25519) Decapsulate(priv, enc []byte) ([]byte, error) {
	if len(enc) != x25519Size {
		return nil, errSize
	}
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	eph, err := ecdh.X25519().NewPublicKey(enc)
	if err != nil {
		return nil, err
	}
	dh, err := k.ECDH(eph)
	if err != nil {
		return nil, err
	}
	return combine(x25519Label, dh, enc, k.PublicKey().Bytes()), nil
}

func combine(label string, parts ...[]byte) []byte {
	h := sha3.New256()
	h.Write([]byte(label))
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}
