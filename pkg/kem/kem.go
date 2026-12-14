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
	case NameP256Hybrid:
		return HybridP256MLKEM768{}, nil
	case NameMLKEM1024:
		return MLKEM1024{}, nil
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
	if !canonicalX25519(pub[:x25519Size]) {
		return nil, nil, errNonCanonical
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
	if !canonicalX25519(pub) {
		return nil, nil, errNonCanonical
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

// ---------------------------------------------------------------- P-256 hybrid

// HybridP256MLKEM768 combines ECDH P-256 with ML-KEM-768, both
// FIPS-approved key establishment schemes (X25519 is not approved).
//
//	public key    = P-256 point (65)    || ML-KEM-768 encapsulation key (1184)
//	private key   = P-256 scalar (32)   || ML-KEM-768 seed (64)
//	encapsulation = ephemeral point (65) || ML-KEM-768 ciphertext (1088)
//	shared secret = SHA3-256(label || ss_mlkem || ss_p256 || eph_p256 || pk_p256)
type HybridP256MLKEM768 struct{}

// NameP256Hybrid is the RWP name of HybridP256MLKEM768.
const NameP256Hybrid = "P256MLKEM768"

const p256Label = "rewrap/v1/kem/P256MLKEM768"

func (HybridP256MLKEM768) Name() string           { return NameP256Hybrid }
func (HybridP256MLKEM768) PostQuantum() bool      { return true }
func (HybridP256MLKEM768) PublicKeySize() int     { return 65 + mlkemPubSize }
func (HybridP256MLKEM768) PrivateKeySize() int    { return 32 + mlkemSeed }
func (HybridP256MLKEM768) EncapsulationSize() int { return 65 + mlkemCTSize }

func (h HybridP256MLKEM768) GenerateKey(rand io.Reader) ([]byte, []byte, error) {
	pk, err := ecdh.P256().GenerateKey(rand)
	if err != nil {
		return nil, nil, err
	}
	seed := make([]byte, mlkemSeed)
	if _, err := io.ReadFull(rand, seed); err != nil {
		return nil, nil, err
	}
	priv := append(pk.Bytes(), seed...)
	pub, err := h.PublicKey(priv)
	return pub, priv, err
}

func (HybridP256MLKEM768) split(priv []byte) (*ecdh.PrivateKey, *mlkem.DecapsulationKey768, error) {
	if len(priv) != 32+mlkemSeed {
		return nil, nil, errSize
	}
	pk, err := ecdh.P256().NewPrivateKey(priv[:32])
	if err != nil {
		return nil, nil, err
	}
	dk, err := mlkem.NewDecapsulationKey768(priv[32:])
	return pk, dk, err
}

func (h HybridP256MLKEM768) PublicKey(priv []byte) ([]byte, error) {
	pk, dk, err := h.split(priv)
	if err != nil {
		return nil, err
	}
	return append(pk.PublicKey().Bytes(), dk.EncapsulationKey().Bytes()...), nil
}

func (HybridP256MLKEM768) Encapsulate(rand io.Reader, pub []byte) ([]byte, []byte, error) {
	if len(pub) != 65+mlkemPubSize {
		return nil, nil, errSize
	}
	peer, err := ecdh.P256().NewPublicKey(pub[:65])
	if err != nil {
		return nil, nil, err
	}
	ek, err := mlkem.NewEncapsulationKey768(pub[65:])
	if err != nil {
		return nil, nil, err
	}
	eph, err := ecdh.P256().GenerateKey(rand)
	if err != nil {
		return nil, nil, err
	}
	ssP, err := eph.ECDH(peer)
	if err != nil {
		return nil, nil, err
	}
	ssM, ct := ek.Encapsulate()
	ephPub := eph.PublicKey().Bytes()
	return combine(p256Label, ssM, ssP, ephPub, pub[:65]), append(ephPub, ct...), nil
}

func (h HybridP256MLKEM768) Decapsulate(priv, enc []byte) ([]byte, error) {
	if len(enc) != 65+mlkemCTSize {
		return nil, errSize
	}
	pk, dk, err := h.split(priv)
	if err != nil {
		return nil, err
	}
	eph, err := ecdh.P256().NewPublicKey(enc[:65])
	if err != nil {
		return nil, err
	}
	ssP, err := pk.ECDH(eph)
	if err != nil {
		return nil, err
	}
	ssM, err := dk.Decapsulate(enc[65:])
	if err != nil {
		return nil, err
	}
	return combine(p256Label, ssM, ssP, enc[:65], pk.PublicKey().Bytes()), nil
}

// ---------------------------------------------------------------- ML-KEM-1024

// MLKEM1024 is pure ML-KEM-1024, the key establishment CNSA 2.0 requires for
// National Security Systems.
type MLKEM1024 struct{}

// NameMLKEM1024 is the RWP name of MLKEM1024.
const NameMLKEM1024 = "MLKEM1024"

const mlkem1024Label = "rewrap/v1/kem/MLKEM1024"

func (MLKEM1024) Name() string           { return NameMLKEM1024 }
func (MLKEM1024) PostQuantum() bool      { return true }
func (MLKEM1024) PublicKeySize() int     { return mlkem.EncapsulationKeySize1024 }
func (MLKEM1024) PrivateKeySize() int    { return mlkemSeed }
func (MLKEM1024) EncapsulationSize() int { return mlkem.CiphertextSize1024 }

func (m MLKEM1024) GenerateKey(rand io.Reader) ([]byte, []byte, error) {
	seed := make([]byte, mlkemSeed)
	if _, err := io.ReadFull(rand, seed); err != nil {
		return nil, nil, err
	}
	pub, err := m.PublicKey(seed)
	return pub, seed, err
}

func (MLKEM1024) PublicKey(priv []byte) ([]byte, error) {
	dk, err := mlkem.NewDecapsulationKey1024(priv)
	if err != nil {
		return nil, err
	}
	return dk.EncapsulationKey().Bytes(), nil
}

func (MLKEM1024) Encapsulate(_ io.Reader, pub []byte) ([]byte, []byte, error) {
	ek, err := mlkem.NewEncapsulationKey1024(pub)
	if err != nil {
		return nil, nil, err
	}
	ss, ct := ek.Encapsulate()
	return combine(mlkem1024Label, ss, ct), ct, nil
}

func (MLKEM1024) Decapsulate(priv, enc []byte) ([]byte, error) {
	dk, err := mlkem.NewDecapsulationKey1024(priv)
	if err != nil {
		return nil, err
	}
	ss, err := dk.Decapsulate(enc)
	if err != nil {
		return nil, err
	}
	return combine(mlkem1024Label, ss, enc), nil
}

// errNonCanonical refuses an X25519 public key that is not in canonical
// form. X25519 ignores the top bit and reduces values above 2^255-19, so
// such a key works for the exchange, but the combiner hashes the key as
// given while the recipient hashes its canonical form: files encrypted to
// it could never be opened.
var errNonCanonical = errors.New("kem: X25519 public key is not in canonical form (top bit set or not reduced): ask for the key again")

// canonicalX25519 reports whether a little-endian X25519 public key is
// below 2^255-19 with the top bit clear.
func canonicalX25519(b []byte) bool {
	if len(b) != 32 || b[31]&0x80 != 0 {
		return false
	}
	// p = 2^255 - 19: 0xed, then 0xff..., then 0x7f (little-endian).
	if b[31] != 0x7f {
		return true
	}
	for i := 30; i >= 1; i-- {
		if b[i] != 0xff {
			return true
		}
	}
	return b[0] < 0xed
}
