package winstore

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

func cert(t *testing.T, key any, pub any, sig x509.SignatureAlgorithm, notAfter time.Time) []byte {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "host.corp.example.com"},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: notAfter, SignatureAlgorithm: sig}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestStoreEntries(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	year := time.Now().Add(365 * 24 * time.Hour)
	entries := []Entry{
		{Store: `LocalMachine\My`, DER: cert(t, rk, &rk.PublicKey, x509.SHA256WithRSA, year), HasKey: true,
			Provider: "Microsoft Software Key Storage Provider", Exportable: "yes"},
		{Store: `LocalMachine\My`, DER: cert(t, ek, &ek.PublicKey, x509.ECDSAWithSHA256, year), HasKey: true,
			Provider: "Microsoft Platform Crypto Provider", Exportable: "no"},
		{Store: `CurrentUser\My`, DER: cert(t, rk, &rk.PublicKey, x509.SHA256WithRSA, time.Now().Add(-time.Hour)), HasKey: true,
			Provider: "Microsoft Enhanced RSA and AES Cryptographic Provider"},
		{Store: `LocalMachine\Root`, DER: cert(t, rk, &rk.PublicKey, x509.SHA256WithRSA, year)},
		{Store: `LocalMachine\My`, DER: []byte("not a certificate")},
	}
	res := ScanEntries("WEB01", "test", entries, scan.Options{SecrecyYears: 10})
	if len(res.Findings) != 4 {
		t.Fatalf("%d findings", len(res.Findings))
	}
	by := map[string]scan.Finding{}
	for _, f := range res.Findings {
		if f.Format != FormatStoreCert || !strings.HasPrefix(f.Location, "winstore://WEB01/") {
			t.Errorf("finding %s %s", f.Format, f.Location)
		}
		by[f.Labels["store"]+"|"+f.Labels["key_provider"]] = f
	}
	sw := by[`LocalMachine\My|Microsoft Software Key Storage Provider`]
	if sw.Labels["private_key"] != "yes" || sw.Labels["key_exportable"] != "yes" || sw.Labels["key_in_hardware"] != "no" ||
		!strings.Contains(sw.Detail, "exportable") || sw.Risk < algo.RiskMedium || !sw.QuantumVulnerable {
		t.Errorf("software key: %+v", sw)
	}
	tpm := by[`LocalMachine\My|Microsoft Platform Crypto Provider`]
	if tpm.Labels["key_in_hardware"] != "yes" || strings.Contains(tpm.Detail, "exportable") {
		t.Errorf("TPM key: %+v", tpm.Labels)
	}
	legacy := by[`CurrentUser\My|Microsoft Enhanced RSA and AES Cryptographic Provider`]
	if !strings.Contains(legacy.Detail, "legacy CryptoAPI provider") || !strings.Contains(strings.ToLower(legacy.Detail), "expired") {
		t.Errorf("legacy CSP: %s", legacy.Detail)
	}
	root := by[`LocalMachine\Root|`]
	if root.Labels["private_key"] != "no" || len(root.Labels["thumbprint"]) != 40 || !strings.HasSuffix(root.Location, root.Labels["thumbprint"]) {
		t.Errorf("root: %+v", root)
	}
}

func TestParseStore(t *testing.T) {
	for in, want := range map[string]string{`LocalMachine\My`: `LocalMachine|My`, "currentuser/My": "CurrentUser|My", `LocalMachine\Remote Desktop`: `LocalMachine|Remote Desktop`} {
		l, n, err := ParseStore(in)
		if err != nil || l+"|"+n != want {
			t.Errorf("%q: %q %q %v", in, l, n, err)
		}
	}
	for _, bad := range []string{"My", `Machine\My`, `LocalMachine\`} {
		if _, _, err := ParseStore(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func templates(t *testing.T) map[string]scan.Finding {
	t.Helper()
	f, err := os.Open("testdata/templates.ldf")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	ts, err := ParseLDIF(f)
	if err != nil {
		t.Fatal(err)
	}
	res := ScanTemplates("templates.ldf", ts, scan.Options{SecrecyYears: 10})
	m := map[string]scan.Finding{}
	for _, f := range res.Findings {
		m[f.Labels["template"]] = f
	}
	return m
}

func TestTemplatesLDIF(t *testing.T) {
	m := templates(t)
	if len(m) != 6 {
		t.Fatalf("%d templates: %v", len(m), m)
	}
	type want struct {
		algo, validity, schema string
		esc1, vulnerable       bool
		minRisk                algo.Risk
		detail                 string
	}
	for name, w := range map[string]want{
		"User":              {"RSA", "365", "1", false, true, algo.RiskHigh, "version 1 template"},
		"WebServer":         {"RSA", "730", "1", false, true, algo.RiskHigh, "issues RSA-2048 keys"},
		"VPNUserAnySubject": {"RSA", "365", "2", true, true, algo.RiskHigh, "ESC1"},
		"LegacyDevices":     {"RSA", "1825", "2", false, true, algo.RiskCritical, "RSA-1024"},
		"ECCWebServer":      {"ECDSA_P384", "365", "4", false, true, algo.RiskHigh, "ECDSA-P384"},
		"CodeSigningSHA1":   {"RSA", "1095", "4", false, true, algo.RiskHigh, "valid 3 years"},
	} {
		f, ok := m[name]
		if !ok {
			t.Errorf("missing %s", name)
			continue
		}
		if f.Location != "adcs://corp.example.com/template/"+name || f.Format != FormatTemplate {
			t.Errorf("%s: %s %s", name, f.Location, f.Format)
		}
		if f.Labels["algorithm"] != w.algo || f.Labels["validity_days"] != w.validity || f.Labels["schema_version"] != w.schema {
			t.Errorf("%s: labels %v", name, f.Labels)
		}
		if (f.Labels["enrollee_supplies_subject"] == "yes") != w.esc1 || f.QuantumVulnerable != w.vulnerable || f.Risk < w.minRisk {
			t.Errorf("%s: esc1 %q vulnerable %v risk %v", name, f.Labels["enrollee_supplies_subject"], f.QuantumVulnerable, f.Risk)
		}
		if !strings.Contains(f.Detail, w.detail) {
			t.Errorf("%s: detail %q lacks %q", name, f.Detail, w.detail)
		}
	}
	// WebServer lets enrollees name the subject, but only for server
	// authentication: not ESC1. ECCWebServer needs manager approval.
	if m["WebServer"].Labels["enrollee_supplies_subject"] != "" || m["ECCWebServer"].Labels["enrollee_supplies_subject"] != "" {
		t.Error("ESC1 false positive")
	}
	if !hasAlg(m["CodeSigningSHA1"], "SHA-1") || m["ECCWebServer"].Labels["hash"] != "SHA384" {
		t.Errorf("hashes: %v / %v", m["CodeSigningSHA1"].Algorithms, m["ECCWebServer"].Labels)
	}
	if !strings.Contains(m["User"].Detail, "legacy Microsoft Base Cryptographic Provider") {
		t.Errorf("base CSP: %s", m["User"].Detail)
	}
}

func hasAlg(f scan.Finding, name string) bool {
	for _, a := range f.Algorithms {
		if a.Name == name {
			return true
		}
	}
	return false
}

func TestTemplatesADJSON(t *testing.T) {
	b, _ := os.ReadFile("testdata/templates-ad.json")
	ts, err := ParseADJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(ts) != 2 || ts[0].Name != "DomainController" || ts[0].Forest != "corp.example.com" || ts[0].Validity != 365*24*time.Hour {
		t.Fatalf("%+v", ts)
	}
	if ts[1].Algorithm != "ECDH_P256" || ts[1].Hash != "SHA256" || ts[1].SchemaVersion != 4 {
		t.Fatalf("%+v", ts[1])
	}
	// PowerShell writes a single object, not an array, when there is one.
	one := []byte(`{"cn":["Only"],"objectclass":["pKICertificateTemplate"],"mspki-minimal-key-size":["4096"]}`)
	if ts, err := ParseADJSON(one); err != nil || len(ts) != 1 || ts[0].MinKeySize != 4096 {
		t.Fatalf("single: %+v %v", ts, err)
	}
	if _, err := ParseADJSON([]byte("not json")); err == nil {
		t.Fatal("bad JSON accepted")
	}
}

func TestLDIFErrors(t *testing.T) {
	for _, bad := range []string{"dn: x\nnocolon\n", "dn: x\nattr:: !!!\n", "dn: x\nattr:< file:///etc/passwd\n"} {
		if _, err := ParseLDIF(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	// Entries that are not templates are ignored.
	ts, err := ParseLDIF(strings.NewReader("dn: CN=x\nobjectClass: container\ncn: x\n"))
	if err != nil || len(ts) != 0 {
		t.Fatalf("%v %v", ts, err)
	}
}
