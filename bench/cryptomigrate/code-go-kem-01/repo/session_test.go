package session

import (
	"bytes"
	"testing"
)

func TestSessionKey(t *testing.T) {
	p, err := NewParty()
	if err != nil {
		t.Fatal(err)
	}
	k1, msg, err := Encapsulate(p.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	k2, err := p.Decapsulate(msg)
	if err != nil || !bytes.Equal(k1, k2) {
		t.Fatalf("both sides should hold the same key: %v", err)
	}
}
