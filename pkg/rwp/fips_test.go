package rwp

import (
	"bytes"
	"crypto/fips140"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"os/exec"
	"testing"

	"github.com/miteshpant/rewrap/pkg/kem"
)

// TestFIPSApprovedSchemes checks the schemes that use only FIPS-approved
// components. CI runs the whole suite with GOFIPS140=v1.0.0
// GODEBUG=fips140=on. (fips140=only is not supported: Go refuses GCM with
// caller-chosen nonces there, and RWP v1 uses counter and fixed nonces.)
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

// QA CRYPTO-4: in strict mode (GODEBUG=fips140=only) Go panics on RWP's
// caller-chosen GCM nonces. Every entry point must return ErrFIPSOnly
// instead. GODEBUG is read at start-up, so the check runs in a child
// process.
func TestStrictFIPSReturnsAnError(t *testing.T) {
	if os.Getenv("RWP_STRICT_FIPS_CHILD") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestStrictFIPSReturnsAnError$", "-test.count=1")
		cmd.Env = append(os.Environ(), "RWP_STRICT_FIPS_CHILD=1", "GODEBUG=fips140=only")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("strict FIPS child: %v\n%s", err, out)
		}
		return
	}
	if !fips140.Enforced() {
		t.Skip("this toolchain does not enforce fips140=only")
	}
	s := kem.MLKEM1024{}
	var pub, priv []byte
	var ct bytes.Buffer
	fips140.WithoutEnforcement(func() {
		pub, priv, _ = s.GenerateKey(rand.Reader)
		Encrypt(&ct, bytes.NewReader([]byte("x")), EncryptOptions{Policy: "p", Recipients: []Wrapper{&KEMRecipient{Scheme: s, KID: "k", Public: pub}}})
	})
	rcpt := &KEMRecipient{Scheme: s, KID: "k", Public: pub}
	id := &KEMIdentity{Scheme: s, KID: "k", Private: priv}
	if err := Encrypt(io.Discard, bytes.NewReader([]byte("x")), EncryptOptions{Policy: "p", Recipients: []Wrapper{rcpt}}); !errors.Is(err, ErrFIPSOnly) {
		t.Errorf("Encrypt: %v", err)
	}
	if _, err := Decrypt(io.Discard, bytes.NewReader(ct.Bytes()), id); !errors.Is(err, ErrFIPSOnly) {
		t.Errorf("Decrypt: %v", err)
	}
	if err := Rewrap(io.Discard, bytes.NewReader(ct.Bytes()), []Unwrapper{id}, RewrapOptions{Policy: "p", Recipients: []Wrapper{rcpt}}); !errors.Is(err, ErrFIPSOnly) {
		t.Errorf("Rewrap: %v", err)
	}
	if _, err := rcpt.Wrap(make([]byte, 32)); !errors.Is(err, ErrFIPSOnly) {
		t.Errorf("Wrap: %v", err)
	}
}
