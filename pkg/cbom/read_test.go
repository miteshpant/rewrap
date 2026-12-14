package cbom

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/miteshpant/rewrap/pkg/algo"
)

// A vendor CBOM in the shape tools such as IBM's CBOMkit produce: an
// application component that depends on algorithm assets.
const vendorCBOM = `{
  "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
  "metadata": {"component": {"type": "application", "name": "Acme Gateway", "version": "7.2"}},
  "components": [
    {"type": "library", "bom-ref": "lib:openssl", "name": "openssl", "version": "3.0.13"},
    {"type": "cryptographic-asset", "bom-ref": "alg:rsa", "name": "RSA-2048",
     "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "pke", "nistQuantumSecurityLevel": 0}}},
    {"type": "cryptographic-asset", "bom-ref": "alg:aes", "name": "AES-256-GCM",
     "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "ae", "nistQuantumSecurityLevel": 5}}},
    {"type": "cryptographic-asset", "bom-ref": "alg:mlkem", "name": "ML-KEM-768",
     "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "kem", "nistQuantumSecurityLevel": 3}}},
    {"type": "cryptographic-asset", "bom-ref": "alg:custom", "name": "AcmeCipher-9",
     "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "signature", "nistQuantumSecurityLevel": 0}}},
    {"type": "cryptographic-asset", "bom-ref": "alg:orphan", "name": "SHA-1",
     "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "hash", "nistQuantumSecurityLevel": 0}}}
  ],
  "dependencies": [
    {"ref": "lib:openssl", "dependsOn": ["alg:rsa", "alg:aes", "alg:custom"]},
    {"ref": "alg:mlkem", "dependsOn": []}
  ]
}`

func TestReadVendorCBOM(t *testing.T) {
	res, err := Read(strings.NewReader(vendorCBOM), ReadOptions{Vendor: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	byLoc := map[string]int{}
	for i, f := range res.Findings {
		byLoc[f.Location] = i
		if f.Labels["vendor"] != "acme" || f.Labels["source"] != "cbom" {
			t.Fatalf("labels %+v", f.Labels)
		}
	}
	i, ok := byLoc["cbom://acme/Acme Gateway 7.2/openssl 3.0.13"]
	if !ok {
		t.Fatalf("component finding missing: %v", byLoc)
	}
	f := res.Findings[i]
	if !f.QuantumVulnerable || f.Risk < algo.RiskHigh || len(f.Algorithms) != 3 {
		t.Fatalf("openssl component: %+v", f)
	}
	// Unknown names fall back to the declared quantum security level.
	var custom bool
	for _, a := range f.Algorithms {
		if a.Name == "AcmeCipher-9" && a.QuantumVulnerable {
			custom = true
		}
	}
	if !custom {
		t.Fatalf("unknown level-0 signature not treated as quantum-vulnerable: %+v", f.Algorithms)
	}
	// Assets no component depends on are still reported.
	if _, ok := byLoc["cbom://acme/Acme Gateway 7.2/ML-KEM-768"]; !ok {
		t.Fatalf("standalone asset missing: %v", byLoc)
	}
	if res.Findings[byLoc["cbom://acme/Acme Gateway 7.2/ML-KEM-768"]].QuantumVulnerable {
		t.Fatal("ML-KEM marked vulnerable")
	}
	if res.Summary.Findings != len(res.Findings) || res.Source != "cbom://acme" {
		t.Fatalf("summary %+v source %s", res.Summary, res.Source)
	}
}

func TestReadRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, sample()); err != nil {
		t.Fatal(err)
	}
	res, err := Read(&buf, ReadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var gpg bool
	for _, f := range res.Findings {
		if strings.HasSuffix(f.Location, "/data/a.gpg") {
			gpg = f.QuantumVulnerable
		}
	}
	if !gpg {
		t.Fatalf("our own export did not round-trip: %+v", res.Findings)
	}
}

func TestReadRejects(t *testing.T) {
	for _, in := range []string{`{}`, `{"bomFormat":"SPDX"}`, `not json`} {
		if _, err := Read(strings.NewReader(in), ReadOptions{}); err == nil {
			t.Errorf("accepted %q", in)
		}
	}
}

func TestEmptyCBOMIsNotAssessed(t *testing.T) {
	res, err := Read(strings.NewReader(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`), ReadOptions{Vendor: "v"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Assessment != "none" || res.Score != 0 {
		t.Fatalf("empty CBOM: assessment %q score %d", res.Assessment, res.Score)
	}
	full, _ := Read(strings.NewReader(vendorCBOM), ReadOptions{Vendor: "acme"})
	if full.Assessment != "complete" || full.Summary.Objects == 0 {
		t.Fatalf("vendor CBOM: %q %d", full.Assessment, full.Summary.Objects)
	}
}

func TestReadAllAssetTypes(t *testing.T) {
	doc := `{"bomFormat":"CycloneDX","specVersion":"1.6",
	 "metadata":{"component":{"name":"Gateway","version":"7"}},
	 "components":[
	  {"type":"application","bom-ref":"app","name":"web"},
	  {"type":"cryptographic-asset","bom-ref":"proto","name":"TLS","cryptoProperties":{"assetType":"protocol","protocolProperties":{"type":"tls","version":"1.0"}}},
	  {"type":"cryptographic-asset","bom-ref":"alg:rsa","name":"RSA-2048","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"signature","nistQuantumSecurityLevel":0}}},
	  {"type":"cryptographic-asset","bom-ref":"cert","name":"web cert","cryptoProperties":{"assetType":"certificate","certificateProperties":{"signatureAlgorithmRef":"alg:rsa","notValidAfter":"2020-01-01T00:00:00Z"}}},
	  {"type":"cryptographic-asset","bom-ref":"key","name":"web key","cryptoProperties":{"assetType":"related-crypto-material","relatedCryptoMaterialProperties":{"type":"private-key","algorithmRef":"alg:rsa"}}}
	 ],
	 "dependencies":[{"ref":"app","dependsOn":["proto","cert","key"]}]}`
	res, err := Read(strings.NewReader(doc), ReadOptions{Vendor: "v"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("findings %+v", res.Findings)
	}
	f := res.Findings[0]
	var n []string
	for _, a := range f.Algorithms {
		n = append(n, a.Name)
	}
	joined := strings.Join(n, ",")
	if !strings.Contains(joined, "TLS 1.0") || !strings.Contains(joined, "RSA-2048") || f.Risk < algo.RiskCritical {
		t.Fatalf("protocol, certificate and key assets dropped: %s risk %v", joined, f.Risk)
	}
}

// A CBOM made by cbomkit-theia v1.3.0 from a folder with an RSA
// certificate, its key and an ECDSA key: keys and certificates refer to
// their algorithms with CycloneDX 1.6's relatedCryptographicAssets, or only
// by name and OID. None may read as safe.
func TestReadCBOMKitTheia(t *testing.T) {
	f, err := os.Open("testdata/cbomkit-theia-1.3.0.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	res, err := Read(f, ReadOptions{Vendor: "cbomkit-theia"})
	if err != nil {
		t.Fatal(err)
	}
	safe := map[string]bool{}
	for _, fd := range res.Findings {
		name := fd.Location[strings.LastIndex(fd.Location, "/")+1:]
		if !fd.QuantumVulnerable {
			safe[name] = true
		}
	}
	if len(res.Findings) != 9 || len(safe) != 1 || !safe["SHA-256"] {
		t.Fatalf("%d findings; read as safe: %v (only SHA-256 should be)", len(res.Findings), safe)
	}
}
