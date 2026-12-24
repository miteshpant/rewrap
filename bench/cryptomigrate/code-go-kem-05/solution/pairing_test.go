package pairing

import (
	"bytes"
	"testing"
)

func TestSessionKey(t *testing.T) {
	p, err := NewDevice()
	if err != nil {
		t.Fatal(err)
	}
	k1, msg, err := Pair(p.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	k2, err := p.Complete(msg)
	if err != nil || !bytes.Equal(k1, k2) {
		t.Fatalf("both sides should hold the same key: %v", err)
	}
}
