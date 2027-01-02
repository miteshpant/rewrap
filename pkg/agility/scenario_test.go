// SPDX-License-Identifier: FSL-1.1-ALv2

package agility

import (
	"strings"
	"testing"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

func finding(format string, algos ...string) scan.Finding {
	f := scan.Finding{Format: format, Location: "/data/x"}
	for _, a := range algos {
		f.Algorithms = append(f.Algorithms, algo.Classify(a))
	}
	return f
}

func TestBuiltinsAreValid(t *testing.T) {
	ids := map[string]bool{}
	for _, s := range Builtins() {
		if err := s.Validate(); err != nil {
			t.Errorf("%s: %v", s.ID, err)
		}
		if ids[s.ID] {
			t.Errorf("duplicate id %s", s.ID)
		}
		ids[s.ID] = true
		if s.Summary == "" || s.Replace == "" {
			t.Errorf("%s: needs a summary and what replaces it", s.ID)
		}
	}
	for _, id := range []string{"quantum", "federal-2030", "nist-2027", "lattice", "ca-compromise", "library-flaw", "legacy"} {
		if _, ok := Builtin(id); !ok {
			t.Errorf("missing built-in %s", id)
		}
	}
}

func bind(t *testing.T, id string, params map[string]string) *Matcher {
	t.Helper()
	s, ok := Builtin(id)
	if !ok {
		t.Fatalf("no scenario %s", id)
	}
	m, err := s.Bind(params)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestQuantumScenario(t *testing.T) {
	m := bind(t, "quantum", nil)
	cases := []struct {
		f    scan.Finding
		want bool
		algo string
	}{
		{finding(scan.FormatCertificate, "RSA-2048"), true, "RSA-2048"},
		{finding("TLS endpoint", "X25519", "AES-256-GCM"), true, "X25519"},
		{finding("TLS endpoint", "X25519MLKEM768", "AES-256-GCM"), false, ""},
		{finding(scan.FormatZip, "AES-256"), false, ""},
		{finding(scan.FormatCertificate, "ML-DSA-65"), false, ""},
	}
	for _, c := range cases {
		got, ok := m.Affected(c.f)
		if ok != c.want {
			t.Errorf("%v: affected %v, want %v", c.f.Algorithms, ok, c.want)
		}
		if c.algo != "" && (len(got) != 1 || got[0].Name != c.algo) {
			t.Errorf("%v: retired %v, want %s only", c.f.Algorithms, got, c.algo)
		}
	}
}

func TestFederalDeadlines(t *testing.T) {
	m := bind(t, "federal-2030", nil)
	kex, _ := m.Affected(finding("TLS endpoint", "X25519"))
	sig, _ := m.Affected(finding(scan.FormatCertificate, "ECDSA-P256"))
	both, _ := m.Affected(finding(scan.FormatCertificate, "RSA-2048", "ECDSA-P256"))
	if d := m.Deadline(kex); d != "2030-12-31" {
		t.Errorf("key exchange deadline %s", d)
	}
	if d := m.Deadline(sig); d != "2031-12-31" {
		t.Errorf("signature deadline %s", d)
	}
	if d := m.Deadline(both); d == "" {
		t.Error("no deadline for RSA and ECDSA")
	}
	if !m.Scenario().HighValueOnly {
		t.Error("the executive order applies to high-value systems")
	}
}

func TestLatticeScenario(t *testing.T) {
	m := bind(t, "lattice", nil)
	if _, ok := m.Affected(finding("TLS endpoint", "X25519MLKEM768")); !ok {
		t.Error("a hybrid with ML-KEM is affected when lattices are weakened")
	}
	if _, ok := m.Affected(finding(scan.FormatCertificate, "RSA-2048")); ok {
		t.Error("RSA is not lattice cryptography")
	}
}

func TestCACompromise(t *testing.T) {
	cert := finding(scan.FormatCertificate, "RSA-2048")
	cert.Labels = map[string]string{"issuer": "CN=Example Issuing CA 2,O=Example"}
	other := finding(scan.FormatCertificate, "RSA-2048")
	other.Labels = map[string]string{"issuer": "CN=Other CA"}
	m := bind(t, "ca-compromise", map[string]string{"issuer": "example issuing"})
	if _, ok := m.Affected(cert); !ok {
		t.Error("certificate from the compromised CA not affected")
	}
	if _, ok := m.Affected(other); ok {
		t.Error("certificate from another CA affected")
	}
	if _, ok := m.Affected(finding(scan.FormatZip, "AES-256")); ok {
		t.Error("a ZIP file is not a certificate")
	}
	all := bind(t, "ca-compromise", nil)
	if _, ok := all.Affected(other); !ok {
		t.Error("without an issuer, every certificate is affected")
	}
}

func TestLibraryFlawNeedsLibrary(t *testing.T) {
	s, _ := Builtin("library-flaw")
	if _, err := s.Bind(nil); err == nil || !strings.Contains(err.Error(), "library") {
		t.Errorf("missing library accepted: %v", err)
	}
	if _, err := s.Bind(map[string]string{"library": "openssl", "colour": "red"}); err == nil {
		t.Error("unknown parameter accepted")
	}
	m := bind(t, "library-flaw", map[string]string{"library": "OpenSSL"})
	lib := scan.Finding{Format: "Cryptographic library", Location: "/usr/lib/libssl.so.3", Detail: "OpenSSL 3.0.13"}
	if _, ok := m.Affected(lib); !ok {
		t.Error("OpenSSL library not affected")
	}
}

func TestLegacyScenario(t *testing.T) {
	m := bind(t, "legacy", nil)
	for _, a := range []string{"SHA-1", "MD5", "3DES", "RC4", "TLS 1.0", "RSA-1024"} {
		if _, ok := m.Affected(finding("TLS endpoint", a)); !ok {
			t.Errorf("%s not retired", a)
		}
	}
	for _, a := range []string{"SHA-256", "AES-256-GCM", "TLS 1.3", "RSA-2048"} {
		if _, ok := m.Affected(finding("TLS endpoint", a)); ok {
			t.Errorf("%s retired", a)
		}
	}
}

func TestParseScenario(t *testing.T) {
	good := `{"id":"drop-p256","name":"P-256 is dropped","summary":"s","replace":"P-384",
	  "retire":[{"algorithms":["P-256","prime256v1"]}],"deadlines":{"asymmetric":"2028-01-01"}}`
	s, err := ParseScenario([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	m, _ := s.Bind(nil)
	if _, ok := m.Affected(finding("TLS endpoint", "ECDHE-P-256")); !ok {
		t.Error("custom scenario did not match")
	}
	for name, bad := range map[string]string{
		"bad id":        `{"id":"Bad ID","name":"n","retire":[{"algorithms":["x"]}]}`,
		"no rules":      `{"id":"x","name":"n","retire":[]}`,
		"empty rule":    `{"id":"x","name":"n","retire":[{}]}`,
		"unknown kind":  `{"id":"x","name":"n","retire":[{"kinds":["magic"]}]}`,
		"bad date":      `{"id":"x","name":"n","retire":[{"kinds":["hash"]}],"deadlines":{"hash":"next year"}}`,
		"undeclared":    `{"id":"x","name":"n","retire":[{"contains":"{who}"}]}`,
		"unknown field": `{"id":"x","name":"n","retire":[{"kinds":["hash"]}],"colour":"red"}`,
		"not json":      `id: x`,
	} {
		if _, err := ParseScenario([]byte(bad)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// nist-2027 retires only quantum-vulnerable algorithms on curves under 384
// bits, by the end of 2027; hybrids such as X25519MLKEM768 contain "25519"
// but NIST keeps them allowed, so they must not be retired.
func TestNIST2027RetiresOnlySmallCurves(t *testing.T) {
	m := bind(t, "nist-2027", nil)
	for _, n := range []string{"ECDSA-P256", "ECDH-P256", "X25519", "Ed25519", "ssh-ed25519", "secp256r1", "prime256v1", "ECDSA-secp256k1", "ECDSA-brainpoolP256r1"} {
		f := scan.Finding{Location: n, Algorithms: []algo.Info{algo.Classify(n)}}
		got, ok := m.Affected(f)
		if !ok || len(got) != 1 {
			t.Errorf("%s not retired: %v %v", n, got, ok)
		}
		if d := m.Deadline(got); d != "2027-12-31" {
			t.Errorf("%s deadline %q, want 2027-12-31", n, d)
		}
	}
	for _, n := range []string{"X25519MLKEM768", "SecP256r1MLKEM768", "mlkem768x25519-sha256", "ECDSA-P384", "P-521", "Ed448", "X448", "RSA-2048", "ML-DSA-65", "AES-256-GCM"} {
		f := scan.Finding{Location: n, Algorithms: []algo.Info{algo.Classify(n)}}
		if got, ok := m.Affected(f); ok {
			t.Errorf("%s retired (%v), but it is not a curve under 384 bits", n, got)
		}
	}
	// A hybrid next to a retired algorithm: only the classical one is listed.
	f := scan.Finding{Location: "tls://x:443", Algorithms: []algo.Info{algo.Classify("X25519MLKEM768"), algo.Classify("ECDSA-P256")}}
	if got, _ := m.Affected(f); len(got) != 1 || got[0].Name != algo.Classify("ECDSA-P256").Name {
		t.Fatalf("affected %v, want only the ECDSA-P256 certificate key", got)
	}
}
