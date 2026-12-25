package archive

import (
	"bytes"
	"testing"
)

func TestEncryptRoundTrip(t *testing.T) {
	r, err := NewReader()
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("0123456789abcdef0123456789abcdef")
	sealed, err := Encrypt(r.PublicKey(), secret)
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.Decrypt(sealed)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("round trip: %v", err)
	}
}
