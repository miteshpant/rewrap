package agree

import (
	"bytes"
	"testing"
)

func TestSessionKey(t *testing.T) {
	p, err := NewSide()
	if err != nil {
		t.Fatal(err)
	}
	k1, msg, err := Derive(p.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	k2, err := p.Accept(msg)
	if err != nil || !bytes.Equal(k1, k2) {
		t.Fatalf("both sides should hold the same key: %v", err)
	}
}
