package cbom

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

func sample() *scan.Result {
	return &scan.Result{
		Tool: "rewrap", Version: "1.2.3", Source: "/data", Finished: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		Findings: []scan.Finding{
			{Location: "/data/a.gpg", Format: "OpenPGP message", Algorithms: []algo.Info{algo.Classify("RSA"), algo.Classify("AES-256")}, QuantumVulnerable: true, Risk: algo.RiskHigh},
			{Location: "/data/b.rwp", Format: "RWP", Algorithms: []algo.Info{algo.Classify("X25519MLKEM768"), algo.Classify("AES-256-GCM")}},
			{Location: "/data/site.crt", Format: "X.509 certificate", Algorithms: []algo.Info{algo.Classify("ECDSA-P-256")},
				Labels: map[string]string{"subject": "CN=example.com", "issuer": "CN=CA", "not_after": "2027-01-01T00:00:00Z"}},
			{Location: "/data/k.pem", Format: "Private key", Algorithms: []algo.Info{algo.Classify("RSA-2048")}, Detail: "unencrypted private key at rest"},
		},
	}
}

type doc struct {
	BOMFormat    string `json:"bomFormat"`
	SpecVersion  string `json:"specVersion"`
	SerialNumber string `json:"serialNumber"`
	Metadata     struct {
		Tools struct {
			Components []struct{ Name, Version string } `json:"components"`
		} `json:"tools"`
	} `json:"metadata"`
	Components []struct {
		Type             string `json:"type"`
		BOMRef           string `json:"bom-ref"`
		Name             string `json:"name"`
		CryptoProperties *struct {
			AssetType           string `json:"assetType"`
			AlgorithmProperties *struct {
				Primitive                string `json:"primitive"`
				ParameterSetIdentifier   string `json:"parameterSetIdentifier"`
				NISTQuantumSecurityLevel *int   `json:"nistQuantumSecurityLevel"`
			} `json:"algorithmProperties"`
			CertificateProperties *struct {
				SubjectName    string `json:"subjectName"`
				NotValidAfter  string `json:"notValidAfter"`
				CertificateFmt string `json:"certificateFormat"`
			} `json:"certificateProperties"`
			RelatedCryptoMaterialProperties *struct {
				Type string `json:"type"`
			} `json:"relatedCryptoMaterialProperties"`
		} `json:"cryptoProperties"`
	} `json:"components"`
	Dependencies []struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn"`
	} `json:"dependencies"`
}

func build(t *testing.T) doc {
	t.Helper()
	var buf bytes.Buffer
	if err := Write(&buf, sample()); err != nil {
		t.Fatal(err)
	}
	var d doc
	if err := json.Unmarshal(buf.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestEnvelope(t *testing.T) {
	d := build(t)
	if d.BOMFormat != "CycloneDX" || d.SpecVersion != "1.6" || len(d.SerialNumber) < 40 {
		t.Fatalf("envelope %+v", d)
	}
	if d.Metadata.Tools.Components[0].Name != "rewrap" || d.Metadata.Tools.Components[0].Version != "1.2.3" {
		t.Fatalf("tool %+v", d.Metadata.Tools)
	}
}

func TestAlgorithmsAreDeduplicatedAndLevelled(t *testing.T) {
	d := build(t)
	levels := map[string]int{}
	prims := map[string]string{}
	refs := map[string]bool{}
	for _, c := range d.Components {
		if refs[c.BOMRef] {
			t.Fatalf("duplicate bom-ref %s", c.BOMRef)
		}
		refs[c.BOMRef] = true
		if c.CryptoProperties != nil && c.CryptoProperties.AssetType == "algorithm" {
			ap := c.CryptoProperties.AlgorithmProperties
			if ap == nil || ap.NISTQuantumSecurityLevel == nil {
				t.Fatalf("algorithm without properties: %+v", c)
			}
			levels[c.Name] = *ap.NISTQuantumSecurityLevel
			prims[c.Name] = ap.Primitive
		}
	}
	want := map[string]int{"RSA": 0, "AES-256": 5, "X25519MLKEM768": 3, "AES-256-GCM": 5, "ECDSA-P-256": 0, "RSA-2048": 0}
	for name, lvl := range want {
		if got, ok := levels[name]; !ok || got != lvl {
			t.Errorf("%s: level %d (present %v), want %d", name, got, ok, lvl)
		}
	}
	if prims["X25519MLKEM768"] != "kem" || prims["ECDSA-P-256"] != "signature" || prims["AES-256-GCM"] != "ae" || prims["RSA"] != "pke" {
		t.Errorf("primitives %v", prims)
	}
	// Every dependency points at components that exist.
	for _, dep := range d.Dependencies {
		if !refs[dep.Ref] {
			t.Errorf("dangling ref %s", dep.Ref)
		}
		for _, r := range dep.DependsOn {
			if !refs[r] {
				t.Errorf("dangling dependsOn %s", r)
			}
		}
	}
}

func TestCertificatesAndKeys(t *testing.T) {
	d := build(t)
	var cert, key bool
	for _, c := range d.Components {
		if c.CryptoProperties == nil {
			continue
		}
		if cp := c.CryptoProperties.CertificateProperties; cp != nil {
			cert = cp.SubjectName == "CN=example.com" && cp.NotValidAfter == "2027-01-01T00:00:00Z" && cp.CertificateFmt == "X.509"
		}
		if rp := c.CryptoProperties.RelatedCryptoMaterialProperties; rp != nil && rp.Type == "private-key" {
			key = true
		}
	}
	if !cert || !key {
		t.Fatalf("certificate=%v private key=%v", cert, key)
	}
}

func TestMerge(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, sample(), sample()); err != nil {
		t.Fatal(err)
	}
	var d doc
	json.Unmarshal(buf.Bytes(), &d)
	files := 0
	for _, c := range d.Components {
		if c.Type == "file" {
			files++
		}
	}
	if files != 4 {
		t.Fatalf("merging two identical scans should not duplicate files: %d", files)
	}
}

// QA SCAN-14: post-quantum parameter sets and levels; no parameter set
// read from a curve or cipher name.
func TestPQParameterSetsAndLevels(t *testing.T) {
	for _, c := range []struct {
		name, set string
		level     int
	}{
		{"ML-DSA-44", "44", 2}, {"ML-DSA-65", "65", 3}, {"ML-DSA-87", "87", 5},
		{"ML-KEM-512", "512", 1}, {"ML-KEM-768", "768", 3}, {"ML-KEM-1024", "1024", 5},
		{"SLH-DSA-SHA2-128s", "SHA2-128s", 1}, {"SLH-DSA-SHAKE-192f", "SHAKE-192f", 3}, {"SLH-DSA-SHA2-256s", "SHA2-256s", 5},
		{"ML-DSA hybrid", "", 2}, {"ML-KEM hybrid", "", 3},
		{"Ed25519", "", 0}, {"ChaCha20-Poly1305", "", 5},
	} {
		a := algo.Classify(c.name)
		if got := paramSet(c.name); got != c.set {
			t.Errorf("%s: parameter set %q, want %q", c.name, got, c.set)
		}
		if got := Level(a); got != c.level {
			t.Errorf("%s: level %d, want %d", c.name, got, c.level)
		}
	}
}
