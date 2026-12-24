package license

import (
	"bytes"
	"testing"
)

func TestWrapRoundTrip(t *testing.T) {
	r, err := NewVendor()
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("0123456789abcdef0123456789abcdef")
	sealed, err := Wrap(r.PublicKey(), secret)
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.Unwrap(sealed)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("round trip: %v", err)
	}
}
