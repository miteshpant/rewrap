package rwp

import (
	"bytes"
	"crypto/fips140"
	"crypto/rand"
	"testing"

	"github.com/miteshpant/rewrap/pkg/kem"
)

// TestFIPSApprovedSchemes checks the schemes built only from FIPS-approved
// components. CI runs the whole suite with GOFIPS140=v1.0.0
// GODEBUG=fips140=on. (fips140=only is not supported yet: Go refuses GCM
// with caller-chosen nonces there, and RWP v1's payload uses counter nonces.)
func TestFIPSApprovedSchemes(t *testing.T) {
	t.Logf("FIPS 140-3 mode enabled=%v enforced=%v", fips140.Enabled(), fips140.Enforced())
	for _, s := range []kem.Scheme{kem.HybridP256MLKEM768{}, kem.MLKEM1024{}} {
		pub, priv, err := s.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("%s: %v", s.Name(), err)
		}
		pt := bytes.Repeat([]byte("fips "), 30000)
		var ct bytes.Buffer
		if err := Encrypt(&ct, bytes.NewReader(pt), EncryptOptions{Policy: "p", Recipients: []Wrapper{&KEMRecipient{Scheme: s, KID: "k", Public: pub}}}); err != nil {
			t.Fatalf("%s encrypt: %v", s.Name(), err)
		}
		var out bytes.Buffer
		if _, err := Decrypt(&out, bytes.NewReader(ct.Bytes()), &KEMIdentity{Scheme: s, KID: "k", Private: priv}); err != nil || !bytes.Equal(out.Bytes(), pt) {
			t.Fatalf("%s decrypt: %v", s.Name(), err)
		}
	}
}
