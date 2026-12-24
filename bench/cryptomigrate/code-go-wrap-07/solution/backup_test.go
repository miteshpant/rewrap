package backup

import (
	"bytes"
	"testing"
)

func TestSealKeyRoundTrip(t *testing.T) {
	r, err := NewRestorer()
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("0123456789abcdef0123456789abcdef")
	sealed, err := SealKey(r.PublicKey(), secret)
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.OpenKey(sealed)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("round trip: %v", err)
	}
}
