package vault

import (
	"bytes"
	"testing"
)

func TestProtectRoundTrip(t *testing.T) {
	r, err := NewKeyholder()
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("0123456789abcdef0123456789abcdef")
	sealed, err := Protect(r.ExportPublic(), secret)
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.Unprotect(sealed)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("round trip: %v", err)
	}
}
