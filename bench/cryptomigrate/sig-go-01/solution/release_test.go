package release

import "testing"

func TestSignVerify(t *testing.T) {
	s, err := NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := s.Sign([]byte("release 1.0"))
	if err != nil || !Verify(s.PublicKey(), []byte("release 1.0"), sig) || Verify(s.PublicKey(), []byte("release 1.1"), sig) {
		t.Fatal("sign and verify")
	}
}
