package updates

import "testing"

func TestSignVerify(t *testing.T) {
	s, err := NewVendor()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := s.SignUpdate([]byte("release 1.0"))
	if err != nil || !VerifyUpdate(s.PublicKey(), []byte("release 1.0"), sig) || VerifyUpdate(s.PublicKey(), []byte("release 1.1"), sig) {
		t.Fatal("sign and verify")
	}
}
