package kem

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func allSchemes() []Scheme {
	return []Scheme{HybridX25519MLKEM768{}, X25519{}, HybridP256MLKEM768{}, MLKEM1024{}}
}

func TestRoundTrip(t *testing.T) {
	for _, s := range allSchemes() {
		t.Run(s.Name(), func(t *testing.T) {
			pub, priv, err := s.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			if len(pub) != s.PublicKeySize() {
				t.Fatalf("public key size %d, want %d", len(pub), s.PublicKeySize())
			}
			ss1, enc, err := s.Encapsulate(rand.Reader, pub)
			if err != nil {
				t.Fatal(err)
			}
			if len(enc) != s.EncapsulationSize() {
				t.Fatalf("enc size %d, want %d", len(enc), s.EncapsulationSize())
			}
			ss2, err := s.Decapsulate(priv, enc)
			if err != nil {
				t.Fatal(err)
			}
			if len(ss1) != 32 || !bytes.Equal(ss1, ss2) {
				t.Fatal("shared secrets differ")
			}
			derived, err := s.PublicKey(priv)
			if err != nil || !bytes.Equal(derived, pub) {
				t.Fatalf("PublicKey(priv) does not match generated public key (err=%v)", err)
			}
		})
	}
}

func TestWrongKeyGivesDifferentSecret(t *testing.T) {
	for _, s := range allSchemes() {
		t.Run(s.Name(), func(t *testing.T) {
			pub, _, _ := s.GenerateKey(rand.Reader)
			_, other, _ := s.GenerateKey(rand.Reader)
			ss1, enc, _ := s.Encapsulate(rand.Reader, pub)
			ss2, err := s.Decapsulate(other, enc)
			if err == nil && bytes.Equal(ss1, ss2) {
				t.Fatal("wrong private key produced the same shared secret")
			}
		})
	}
}

func TestTamperedEncapsulation(t *testing.T) {
	s := HybridX25519MLKEM768{}
	pub, priv, _ := s.GenerateKey(rand.Reader)
	ss1, enc, _ := s.Encapsulate(rand.Reader, pub)
	// Flip a bit in the classical part and in the ML-KEM part: both halves
	// must contribute to the combined secret.
	for _, idx := range []int{0, 40, len(enc) - 1} {
		bad := bytes.Clone(enc)
		bad[idx] ^= 1
		ss2, err := s.Decapsulate(priv, bad)
		if err == nil && bytes.Equal(ss1, ss2) {
			t.Fatalf("tampering byte %d did not change the shared secret", idx)
		}
	}
}

func TestBadSizes(t *testing.T) {
	for _, s := range allSchemes() {
		if _, _, err := s.Encapsulate(rand.Reader, []byte{1, 2, 3}); err == nil {
			t.Errorf("%s: short public key accepted", s.Name())
		}
		_, priv, _ := s.GenerateKey(rand.Reader)
		if _, err := s.Decapsulate(priv, []byte{1}); err == nil {
			t.Errorf("%s: short encapsulation accepted", s.Name())
		}
	}
}

func TestLookup(t *testing.T) {
	for _, s := range allSchemes() {
		got, err := Lookup(s.Name())
		if err != nil || got.Name() != s.Name() {
			t.Fatalf("Lookup(%q) = %v, %v", s.Name(), got, err)
		}
	}
	if _, err := Lookup("RSA-OAEP"); err == nil {
		t.Fatal("unknown scheme accepted")
	}
	if !(HybridP256MLKEM768{}).PostQuantum() || !(MLKEM1024{}).PostQuantum() {
		t.Fatal("new schemes must be post-quantum")
	}
	if !(HybridX25519MLKEM768{}).PostQuantum() || (X25519{}).PostQuantum() {
		t.Fatal("PostQuantum flags wrong")
	}
}

func TestDeterministicFromSeed(t *testing.T) {
	// Private keys are stored as seeds; regenerating from the same seed
	// must give the same public key (needed for keyring round-trips).
	s := HybridX25519MLKEM768{}
	_, priv, _ := s.GenerateKey(rand.Reader)
	p1, _ := s.PublicKey(priv)
	p2, _ := s.PublicKey(bytes.Clone(priv))
	if !bytes.Equal(p1, p2) {
		t.Fatal("public key not deterministic from private seed")
	}
}

func TestP256HybridTamper(t *testing.T) {
	s := HybridP256MLKEM768{}
	pub, priv, _ := s.GenerateKey(rand.Reader)
	ss1, enc, _ := s.Encapsulate(rand.Reader, pub)
	for _, idx := range []int{1, 70, len(enc) - 1} { // P-256 point and ML-KEM ciphertext
		bad := bytes.Clone(enc)
		bad[idx] ^= 1
		if ss2, err := s.Decapsulate(priv, bad); err == nil && bytes.Equal(ss1, ss2) {
			t.Fatalf("tampering byte %d did not change the secret", idx)
		}
	}
}
