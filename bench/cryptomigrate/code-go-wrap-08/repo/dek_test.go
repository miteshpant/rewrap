package dek

import (
	"bytes"
	"testing"
)

func TestWrapDEKRoundTrip(t *testing.T) {
	r, err := NewCustodian()
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("0123456789abcdef0123456789abcdef")
	sealed, err := WrapDEK(r.PublicKey(), secret)
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.UnwrapDEK(sealed)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("round trip: %v", err)
	}
}
