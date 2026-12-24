package manifest

import "testing"

func TestSignVerify(t *testing.T) {
	s, err := NewPublisher()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := s.SignManifest([]byte("release 1.0"))
	if err != nil || !VerifyManifest(s.Public(), []byte("release 1.0"), sig) || VerifyManifest(s.Public(), []byte("release 1.1"), sig) {
		t.Fatal("sign and verify")
	}
}
