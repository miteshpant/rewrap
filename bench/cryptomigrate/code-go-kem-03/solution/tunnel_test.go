package tunnel

import (
	"bytes"
	"testing"
)

func TestSessionKey(t *testing.T) {
	p, err := NewEndpoint()
	if err != nil {
		t.Fatal(err)
	}
	k1, msg, err := Open(p.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	k2, err := p.Accept(msg)
	if err != nil || !bytes.Equal(k1, k2) {
		t.Fatalf("both sides should hold the same key: %v", err)
	}
}
