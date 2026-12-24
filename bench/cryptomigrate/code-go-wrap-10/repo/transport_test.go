package transport

import (
	"bytes"
	"testing"
)

func TestSealRoundTrip(t *testing.T) {
	r, err := NewReceiver()
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("0123456789abcdef0123456789abcdef")
	sealed, err := Seal(r.PublicKey(), secret)
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.Open(sealed)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("round trip: %v", err)
	}
}
