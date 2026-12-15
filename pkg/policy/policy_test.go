package policy

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miteshpant/rewrap/pkg/rwp"
)

func hdr(policy string, types ...string) *rwp.Header {
	h := &rwp.Header{Policy: policy}
	for _, t := range types {
		h.Recipients = append(h.Recipients, rwp.Recipient{Type: t})
	}
	return h
}

func TestBuiltins(t *testing.T) {
	s := Builtin()
	p, ok := s.Get("pq-hybrid")
	if !ok || p.KEM != "X25519MLKEM768" || p.Deprecated {
		t.Fatalf("pq-hybrid = %+v", p)
	}
	if s.Default != "pq-hybrid" {
		t.Fatalf("default = %q", s.Default)
	}
	l, ok := s.Get("legacy-x25519")
	if !ok || !l.Deprecated {
		t.Fatalf("legacy policy = %+v", l)
	}
}

func TestCompliance(t *testing.T) {
	s := Builtin()
	cases := []struct {
		name   string
		h      *rwp.Header
		target string
		want   bool
	}{
		{"hybrid ok", hdr("pq-hybrid", "X25519MLKEM768"), "pq-hybrid", true},
		{"classical recipient", hdr("pq-hybrid", "X25519"), "pq-hybrid", false},
		{"mixed recipients: one weak recipient weakens the file", hdr("pq-hybrid", "X25519MLKEM768", "X25519"), "pq-hybrid", false},
		{"other policy name but compliant recipients", hdr("legacy-x25519", "X25519MLKEM768"), "pq-hybrid", false},
		{"long-term needs its own policy", hdr("pq-hybrid", "X25519MLKEM768"), "pq-hybrid-25y", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ok, reason := s.Compliant(c.h, c.target)
			if ok != c.want {
				t.Fatalf("Compliant = %v (%s), want %v", ok, reason, c.want)
			}
			if !ok && reason == "" {
				t.Fatal("non-compliance without reason")
			}
		})
	}
}

func TestUnknownTarget(t *testing.T) {
	if ok, _ := Builtin().Compliant(hdr("x", "X25519MLKEM768"), "nope"); ok {
		t.Fatal("unknown target policy should never be compliant")
	}
}

func TestLoadMergesWithBuiltins(t *testing.T) {
	p := filepath.Join(t.TempDir(), "policies.json")
	os.WriteFile(p, []byte(`{
	  "default": "patients",
	  "policies": [
	    {"name": "patients", "description": "PHI", "kem": "X25519MLKEM768", "secrecy_years": 30}
	  ]
	}`), 0o644)
	s, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if s.Default != "patients" {
		t.Fatalf("default %q", s.Default)
	}
	if pp, ok := s.Get("patients"); !ok || pp.SecrecyYears != 30 {
		t.Fatalf("custom policy %+v", pp)
	}
	if _, ok := s.Get("pq-hybrid"); !ok {
		t.Fatal("builtins lost after load")
	}
}

func TestLoadValidation(t *testing.T) {
	dir := t.TempDir()
	bad := map[string]string{
		"unknown kem":     `{"policies":[{"name":"x","kem":"RSA-OAEP"}]}`,
		"missing name":    `{"policies":[{"kem":"X25519MLKEM768"}]}`,
		"unknown default": `{"default":"ghost","policies":[]}`,
		"not json":        `{`,
	}
	for name, body := range bad {
		p := filepath.Join(dir, name+".json")
		os.WriteFile(p, []byte(body), 0o644)
		if _, err := Load(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Load(filepath.Join(dir, "missing.json")); err == nil {
		t.Error("missing file accepted")
	}
}

func TestFormats(t *testing.T) {
	s := Builtin()
	p, ok := s.Get("openpgp-pq")
	if !ok || p.Format != FormatOpenPGP || p.KEM != "ML-KEM-768+X25519" {
		t.Fatalf("openpgp-pq = %+v", p)
	}
	if q, _ := s.Get("pq-hybrid"); q.EffectiveFormat() != FormatRWP {
		t.Fatalf("default format = %q", q.EffectiveFormat())
	}
	// RWP files never satisfy an OpenPGP policy.
	if ok, reason := s.Compliant(hdr("openpgp-pq", "X25519MLKEM768"), "openpgp-pq"); ok || reason == "" {
		t.Fatal("RWP header accepted under an OpenPGP policy")
	}
	good := `{"policies":[{"name":"archive-pgp","format":"openpgp","kem":"ML-KEM-1024+X448","secrecy_years":30}]}`
	if _, err := Parse([]byte(good)); err != nil {
		t.Fatalf("valid OpenPGP policy rejected: %v", err)
	}
	for _, bad := range []string{
		`{"policies":[{"name":"x","format":"openpgp","kem":"X25519MLKEM768"}]}`, // RWP KEM name under OpenPGP
		`{"policies":[{"name":"x","format":"zip","kem":"X25519MLKEM768"}]}`,
		`{"policies":[{"name":"x","format":"rwp","kem":"ML-KEM-768+X25519"}]}`,
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestAgeFormat(t *testing.T) {
	p, ok := Builtin().Get("age-pq")
	if !ok || p.EffectiveFormat() != FormatAge || p.KEM != "mlkem768x25519" {
		t.Fatalf("age-pq = %+v", p)
	}
	if _, err := Parse([]byte(`{"policies":[{"name":"x","format":"age","kem":"X25519"}]}`)); err == nil {
		t.Fatal("classical age policy accepted")
	}
}

func TestPostQuantum(t *testing.T) {
	s := Builtin()
	for name, want := range map[string]bool{"pq-hybrid": true, "pq-fips": true, "cnsa2": true, "openpgp-pq": true, "age-pq": true, "legacy-x25519": false} {
		p, ok := s.Get(name)
		if !ok {
			t.Fatalf("%s missing", name)
		}
		if got := p.PostQuantum(); got != want {
			t.Errorf("%s: PostQuantum() = %v", name, got)
		}
	}
	if (Policy{Name: "x", KEM: "kms:aws"}).PostQuantum() != true {
		t.Error("KMS wrapping (symmetric AES-256 key in the KMS) counts as post-quantum")
	}
	if (Policy{Name: "x", KEM: "X25519MLKEM768", Deprecated: true}).PostQuantum() {
		t.Error("deprecated policies are not migration targets")
	}
}

func TestKMSTypesArePostQuantumOnlyWhenSymmetric(t *testing.T) {
	for kms, want := range map[string]bool{"kms:aws": true, "kms:gcp": true, "kms:vault": true, "kms:azure": true, "kms:pkcs11": true,
		"kms:azure-rsa": false, "kms:something-new": false} {
		if got := (Policy{Name: "x", KEM: kms}).PostQuantum(); got != want {
			t.Errorf("%s: PostQuantum() = %v, want %v", kms, got, want)
		}
	}
}

func TestBuiltinPoliciesCannotBeRedefined(t *testing.T) {
	_, err := Parse([]byte(`{"policies":[{"name":"pq-hybrid","kem":"kms:azure-rsa"}]}`))
	if err == nil || !strings.Contains(err.Error(), "built-in") {
		t.Fatalf("redefining a built-in policy must be refused: %v", err)
	}
	if _, err := Parse([]byte(`{"default":"mine","policies":[{"name":"mine","kem":"X25519MLKEM768"}]}`)); err != nil {
		t.Fatalf("custom policy: %v", err)
	}
}

// QA CRYPTO-9: a kms:vault recipient whose wrapped key has the size of an RSA
// ciphertext is reported as kms:vault-rsa and is not compliant.
func TestVaultRSARecipientIsNotQuantumSafe(t *testing.T) {
	aes := rwp.Recipient{Type: "kms:vault", Wrapped: []byte("vault:v1:" + base64.StdEncoding.EncodeToString(make([]byte, 60)))}
	rsa := rwp.Recipient{Type: "kms:vault", Wrapped: []byte("vault:v1:" + base64.StdEncoding.EncodeToString(make([]byte, 256)))}
	if got := RecipientAlgorithm(aes); got != "kms:vault" {
		t.Errorf("AES-GCM wrap: %s", got)
	}
	if got := RecipientAlgorithm(rsa); got != VaultRSA {
		t.Errorf("RSA wrap: %s", got)
	}
	if got := RecipientAlgorithm(rwp.Recipient{Type: "kms:aws", Wrapped: make([]byte, 300)}); got != "kms:aws" {
		t.Errorf("other types are unchanged: %s", got)
	}
	s, err := Parse([]byte(`{"policies":[{"name":"vault","kem":"kms:vault"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.Compliant(&rwp.Header{Policy: "vault", Recipients: []rwp.Recipient{aes}}, "vault"); !ok {
		t.Error("AES-wrapped vault recipient should be compliant")
	}
	if ok, why := s.Compliant(&rwp.Header{Policy: "vault", Recipients: []rwp.Recipient{rsa}}, "vault"); ok || !strings.Contains(why, VaultRSA) {
		t.Errorf("RSA-wrapped vault recipient compliant: %v %s", ok, why)
	}
}
