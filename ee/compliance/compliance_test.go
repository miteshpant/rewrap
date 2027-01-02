package compliance

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/policy"
	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/server/api"
)

func finding(loc, format string, names ...string) scan.Finding {
	f := scan.Finding{Location: loc, Format: format}
	for _, n := range names {
		a := algo.Classify(n)
		f.Algorithms = append(f.Algorithms, a)
		if a.QuantumVulnerable {
			f.QuantumVulnerable = true
		}
		if a.Risk > f.Risk {
			f.Risk = a.Risk
		}
	}
	return f
}

func input(findings ...scan.Finding) Input {
	return Input{
		Findings: findings,
		Sources:  []api.ScanSummary{{Location: "/data", Finished: time.Now().Add(-24 * time.Hour)}},
		Policies: policy.Builtin(),
	}
}

func control(t *testing.T, r *Report, id string) Control {
	t.Helper()
	for _, c := range r.Controls {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("control %s missing", id)
	return Control{}
}

func TestPacksExist(t *testing.T) {
	ids := map[string]bool{}
	for _, p := range Packs() {
		ids[p.ID] = true
		if p.Title == "" || p.Reference == "" {
			t.Fatalf("pack %+v incomplete", p)
		}
	}
	for _, want := range []string{"nist-pqc", "cnsa-2.0", "pci-dss-4", "dora"} {
		if !ids[want] {
			t.Errorf("pack %s missing", want)
		}
	}
	if _, err := Evaluate("nope", input()); err == nil {
		t.Fatal("unknown pack accepted")
	}
}

func TestNISTPQC(t *testing.T) {
	clean := input(finding("/data/a.rwp", scan.FormatRWP, "X25519MLKEM768", "AES-256-GCM"))
	r, _ := Evaluate("nist-pqc", clean)
	for _, c := range r.Controls {
		if c.Status == StatusFail {
			t.Fatalf("clean inventory fails %s: %s", c.ID, c.Detail)
		}
	}

	dirty := input(
		finding("/data/a.gpg", scan.FormatOpenPGP, "RSA"),
		finding("/data/site.crt", scan.FormatCertificate, "ECDSA-P-256"),
		finding("/data/x.zip", scan.FormatZip, "ZipCrypto"),
	)
	r, _ = Evaluate("nist-pqc", dirty)
	if c := control(t, r, "PQC-2"); c.Status != StatusFail || c.Count != 1 || c.Examples[0] != "/data/a.gpg" {
		t.Fatalf("key establishment control %+v", c)
	}
	if c := control(t, r, "PQC-3"); c.Status != StatusFail || c.Count != 1 {
		t.Fatalf("signature control %+v", c)
	}
	if c := control(t, r, "PQC-4"); c.Status != StatusFail || c.Count != 1 {
		t.Fatalf("broken algorithms control %+v", c)
	}
	if r.Summary[StatusFail] < 3 {
		t.Fatalf("summary %v", r.Summary)
	}
}

func TestCNSAFlagsMLKEM768Honestly(t *testing.T) {
	r, _ := Evaluate("cnsa-2.0", input(finding("/data/a.rwp", scan.FormatRWP, "X25519MLKEM768", "AES-256-GCM")))
	c := control(t, r, "CNSA-1")
	if c.Status != StatusFail || !strings.Contains(c.Detail, "ML-KEM-1024") {
		t.Fatalf("CNSA 2.0 requires ML-KEM-1024; ML-KEM-768 hybrids must not pass: %+v", c)
	}
	r, _ = Evaluate("cnsa-2.0", input(finding("/data/k", scan.FormatRWP, "AES-128-GCM")))
	if c := control(t, r, "CNSA-2"); c.Status != StatusFail {
		t.Fatalf("AES-128 under CNSA 2.0: %+v", c)
	}
}

// QA CRYPTO-3: a cnsa2 file uses ML-KEM-1024 and AES-256, but RWP v1
// derives keys with HKDF-SHA256, MACs with HMAC-SHA256 and combines KEM
// secrets with SHA3-256. CNSA 2.0 requires SHA-384/512, so CNSA-4 must fail
// rather than report "not assessed".
func TestCNSAHashSeesRWPv1(t *testing.T) {
	r, _ := Evaluate("cnsa-2.0", input(finding("/data/a.rwp", scan.FormatRWP, "MLKEM1024", "AES-256-GCM")))
	if c := control(t, r, "CNSA-1"); c.Status != StatusPass {
		t.Fatalf("ML-KEM-1024 fails CNSA-1: %+v", c)
	}
	c := control(t, r, "CNSA-4")
	if c.Status != StatusFail || c.Count != 1 || !strings.Contains(c.Detail, "SHA-256") {
		t.Fatalf("cnsa2 RWP file passes CNSA-4: %+v", c)
	}
	// Counted in one pass (the server's path) the result is the same.
	in := input()
	in.Counts = Count(slices.Values([]scan.Finding{finding("/data/a.rwp", scan.FormatRWP, "MLKEM1024", "AES-256-GCM")}))
	r, _ = Evaluate("cnsa-2.0", in)
	if c := control(t, r, "CNSA-4"); c.Status != StatusFail {
		t.Fatalf("counted: %+v", c)
	}
	r, _ = Evaluate("cnsa-2.0", input(finding("/data/c.crt", scan.FormatCertificate, "ML-DSA-87")))
	if c := control(t, r, "CNSA-4"); c.Status != StatusNA {
		t.Fatalf("no RWP files, no broken hashes: %+v", c)
	}
}

func TestPCIInventoryFreshness(t *testing.T) {
	in := input()
	in.Sources[0].Finished = time.Now().Add(-400 * 24 * time.Hour)
	r, _ := Evaluate("pci-dss-4", in)
	if c := control(t, r, "PCI-12.3.3"); c.Status != StatusFail {
		t.Fatalf("stale inventory passes 12.3.3: %+v", c)
	}
	in.Sources = nil
	r, _ = Evaluate("pci-dss-4", in)
	if c := control(t, r, "PCI-12.3.3"); c.Status != StatusFail {
		t.Fatalf("missing inventory passes 12.3.3: %+v", c)
	}
	key := finding("/keys/k.pem", scan.FormatPrivateKey, "RSA-2048")
	key.Detail = "unencrypted private key at rest"
	r, _ = Evaluate("pci-dss-4", input(key))
	if c := control(t, r, "PCI-3.6"); c.Status != StatusFail {
		t.Fatalf("unencrypted key passes 3.6: %+v", c)
	}
}

func TestDORAAndHTML(t *testing.T) {
	cert := finding("/c.crt", scan.FormatCertificate, "RSA-2048")
	cert.Detail = "certificate x expired on 2020-01-01"
	r, _ := Evaluate("dora", input(cert))
	if c := control(t, r, "DORA-7"); c.Status != StatusFail {
		t.Fatalf("expired certificate passes key lifecycle: %+v", c)
	}
	var buf bytes.Buffer
	if err := HTML(&buf, r); err != nil {
		t.Fatal(err)
	}
	h := buf.String()
	if !strings.Contains(h, "DORA") || !strings.Contains(h, "/c.crt") || !strings.Contains(h, "not an attestation") {
		t.Fatal("html report incomplete")
	}
}

// Absence of evidence is never a pass.
func TestNoEvidenceNeverPasses(t *testing.T) {
	for _, pk := range Packs() {
		r, err := Evaluate(pk.ID, Input{Policies: policy.Builtin()})
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range r.Controls {
			if c.Status == StatusPass {
				t.Errorf("%s %s passes with nothing scanned", pk.ID, c.ID)
			}
		}
		unread := Input{Policies: policy.Builtin(), Sources: []api.ScanSummary{{Location: "/data", Finished: time.Now(), Objects: 1000, Errors: 1000, Assessment: "none"}}}
		r, _ = Evaluate(pk.ID, unread)
		for _, c := range r.Controls {
			if c.Status == StatusPass {
				t.Errorf("%s %s passes when every read failed", pk.ID, c.ID)
			}
		}
		partial := Input{Policies: policy.Builtin(), Sources: []api.ScanSummary{{Location: "/data", Finished: time.Now(), Objects: 10, Errors: 2, Assessment: "partial"}}}
		r, _ = Evaluate(pk.ID, partial)
		for _, c := range r.Controls {
			if c.Status == StatusPass {
				t.Errorf("%s %s passes on partial evidence", pk.ID, c.ID)
			}
			if c.Status == StatusWarn && !strings.Contains(c.Detail, "incomplete") {
				t.Errorf("%s %s warns without saying the evidence is incomplete: %s", pk.ID, c.ID, c.Detail)
			}
		}
	}
}

func TestCompleteEvidenceCanPass(t *testing.T) {
	in := input(finding("/data/a.rwp", scan.FormatRWP, "X25519MLKEM768", "AES-256-GCM"))
	in.Sources[0].Assessment, in.Sources[0].Objects = "complete", 1
	r, _ := Evaluate("nist-pqc", in)
	if control(t, r, "PQC-2").Status != StatusPass {
		t.Fatalf("complete clean evidence should pass: %+v", control(t, r, "PQC-2"))
	}
}

func TestPCIUsesTypedEvidence(t *testing.T) {
	code := scan.Finding{Location: "/repo/main.go", Line: 12, Format: scan.FormatCode, Risk: algo.RiskHigh, Detail: "line 12: hardcoded private key → RSA",
		Labels: map[string]string{"key_unencrypted": "yes"}}
	endpoint := scan.Finding{Location: "tls://old.example.com:443", Format: "TLS endpoint", Risk: algo.RiskMedium,
		Labels: map[string]string{"expired": "yes"}}
	in := input(code, endpoint)
	in.Sources[0].Assessment = "complete"
	r, _ := Evaluate("pci-dss-4", in)
	if c := control(t, r, "PCI-3.6"); c.Status != StatusFail {
		t.Fatalf("hardcoded private key in source passes PCI-3.6: %+v", c)
	}
	r, _ = Evaluate("dora", in)
	if c := control(t, r, "DORA-7"); c.Status != StatusFail || !strings.Contains(strings.Join(c.Examples, " "), "tls://old.example.com:443") {
		t.Fatalf("an expired certificate on a TLS endpoint is not reported: %+v", c)
	}
}

// Counting in one pass gives the same report as evaluating the findings.
func TestCountsMatchFindings(t *testing.T) {
	key := finding("/data/id_rsa", scan.FormatPrivateKey, "RSA-2048")
	key.Labels = map[string]string{"key_unencrypted": "yes"}
	cert := finding("/data/old.crt", scan.FormatCertificate, "RSA-1024")
	cert.Labels = map[string]string{"expired": "yes"}
	old := finding("/data/a.rwp", scan.FormatRWP, "X25519", "AES-256-GCM")
	old.Policy = "legacy-x25519"
	fs := []scan.Finding{key, cert, old,
		finding("/data/b.rwp", scan.FormatRWP, "X25519MLKEM768", "AES-128-GCM"),
		finding("tls://shop:443", "TLS endpoint", "RSA", "3DES"),
		finding("/data/c.zip", "ZIP archive", "ZipCrypto"),
		finding("/data/d.pgp", "OpenPGP message", "RSA-3072", "SHA-1")}
	for _, pk := range Packs() {
		want, _ := Evaluate(pk.ID, input(fs...))
		in := input()
		in.Counts = Count(func(yield func(scan.Finding) bool) {
			for _, f := range fs {
				if !yield(f) {
					return
				}
			}
		})
		got, _ := Evaluate(pk.ID, in)
		want.Generated, got.Generated = time.Time{}, time.Time{}
		var a, b bytes.Buffer
		HTML(&a, want)
		HTML(&b, got)
		if a.String() != b.String() || got.Findings != len(fs) {
			t.Errorf("%s: counted report differs", pk.ID)
		}
	}
}

// NIST's December 30, 2026 schedule deprecates elliptic curves smaller than
// 384 bits now and disallows them after 2027; hybrids with ML-KEM stay
// allowed. PQC-6 must catch each spelling of a small curve, and must not
// count hybrids, larger curves or keys whose curve is unknown.
func TestNISTSmallCurves(t *testing.T) {
	small := []string{"ECDSA-P-256", "ECDSA-P256", "ECDH-P256", "P-256", "secp256r1", "prime256v1",
		"X25519", "Ed25519", "ssh-ed25519", "curve25519-sha256", "ECDSA-secp256k1", "ECDSA-brainpoolP256r1"}
	for _, n := range small {
		a := algo.Classify(n)
		if !a.QuantumVulnerable {
			t.Errorf("%s: not classified as quantum-vulnerable (%+v); PQC-6 relies on it", n, a)
			continue
		}
		r, _ := Evaluate("nist-pqc", input(finding("/data/"+n, scan.FormatCertificate, n)))
		if c := control(t, r, "PQC-6"); c.Status != StatusFail || c.Count != 1 {
			t.Errorf("%s: PQC-6 %+v, want a failure", n, c)
		}
	}
	for _, n := range []string{"X25519MLKEM768", "SecP256r1MLKEM768", "mlkem768x25519-sha256", "sntrup761x25519-sha512",
		"ECDSA-P384", "ECDH-P384", "P-521", "X448", "Ed448", "RSA-2048", "AES-256-GCM", "ML-DSA-65", "EC"} {
		r, _ := Evaluate("nist-pqc", input(finding("/data/"+n, scan.FormatCertificate, n)))
		if c := control(t, r, "PQC-6"); c.Status == StatusFail {
			t.Errorf("%s: PQC-6 fails (%s); only curves under 384 bits count", n, c.Detail)
		}
	}
	// The server evaluates from counts made in one pass; they must agree.
	in := input(finding("/data/a.crt", scan.FormatCertificate, "ECDSA-P256"), finding("/data/b.crt", scan.FormatCertificate, "ECDSA-P384"))
	counted := in
	counted.Counts = Count(slices.Values(in.Findings))
	counted.Findings = nil
	r1, _ := Evaluate("nist-pqc", in)
	r2, _ := Evaluate("nist-pqc", counted)
	if a, b := control(t, r1, "PQC-6"), control(t, r2, "PQC-6"); a.Count != 1 || b.Count != 1 || a.Status != b.Status {
		t.Fatalf("counted and direct disagree: %+v vs %+v", a, b)
	}
	// No old deadline is cited any more.
	for _, p := range Packs() {
		if p.ID == "nist-pqc" && (strings.Contains(p.Reference, "2035") || !strings.Contains(p.Reference, "2027") || !strings.Contains(p.Reference, "2032")) {
			t.Fatalf("nist-pqc reference is not the December 30, 2026 schedule: %s", p.Reference)
		}
	}
	r, _ := Evaluate("nist-pqc", input())
	for _, c := range r.Controls {
		if strings.Contains(c.Reference, "2035") || strings.Contains(c.Reference, "after 2030") {
			t.Errorf("%s still cites the superseded dates: %s", c.ID, c.Reference)
		}
	}
}
