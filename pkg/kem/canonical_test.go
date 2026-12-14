package kem

import (
	"crypto/rand"
	"testing"
)

// A non-canonical X25519 public key (top bit set, or not reduced) is
// refused: the combiner hashes the key as given while the recipient hashes
// its canonical form, so nobody could open what was encrypted to it.
func TestNonCanonicalX25519Refused(t *testing.T) {
	for _, s := range []Scheme{X25519{}, HybridX25519MLKEM768{}} {
		pub, _, err := s.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.Encapsulate(rand.Reader, pub); err != nil {
			t.Fatalf("%s: canonical key refused: %v", s.Name(), err)
		}
		bad := append([]byte(nil), pub...)
		bad[31] |= 0x80
		if _, _, err := s.Encapsulate(rand.Reader, bad); err == nil {
			t.Errorf("%s: top bit set accepted", s.Name())
		}
		p := append([]byte(nil), pub...) // p itself: 2^255-19
		p[0] = 0xed
		for i := 1; i < 31; i++ {
			p[i] = 0xff
		}
		p[31] = 0x7f
		if _, _, err := s.Encapsulate(rand.Reader, p); err == nil {
			t.Errorf("%s: unreduced key accepted", s.Name())
		}
	}
	if !canonicalX25519(append(make([]byte, 31), 0x7f)) || canonicalX25519(make([]byte, 31)) {
		t.Error("canonical edge cases")
	}
}
