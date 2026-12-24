package escrow

import (
	"bytes"
	"testing"
)

func TestDepositRoundTrip(t *testing.T) {
	r, err := NewAgent()
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("0123456789abcdef0123456789abcdef")
	sealed, err := Deposit(r.PublicKey(), secret)
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.Withdraw(sealed)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("round trip: %v", err)
	}
}
