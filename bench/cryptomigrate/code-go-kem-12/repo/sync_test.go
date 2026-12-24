package sync

import (
	"bytes"
	"testing"
)

func TestSessionKey(t *testing.T) {
	p, err := NewReplica()
	if err != nil {
		t.Fatal(err)
	}
	k1, msg, err := Offer(p.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	k2, err := p.Take(msg)
	if err != nil || !bytes.Equal(k1, k2) {
		t.Fatalf("both sides should hold the same key: %v", err)
	}
}
