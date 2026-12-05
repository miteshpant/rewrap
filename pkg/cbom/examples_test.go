package cbom

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// CBOMs written by other tools must import with the right verdicts, not
// only Rewrap's own. These are the CycloneDX project's published examples
// (testdata/cyclonedx-examples/README.md).
func TestImportCycloneDXExamples(t *testing.T) {
	want := map[string]bool{ // algorithm name -> quantum-vulnerable
		"ECDH-secp521r1":            true,
		"ML-KEM-1024":               false,
		"RSA-2048":                  true,
		"SHA512withRSA":             true,
		"RSA-PKCS1-1.5-SHA512":      true,
		"RSA-PKCS1-1.5-SHA256-2048": true,
		"X25519":                    true,
		"AES-128-GCM":               false,
		"AES-256-GCM":               false,
		"AES-128-GCM-128-12":        false,
	}
	files, err := filepath.Glob("testdata/cyclonedx-examples/*.json")
	if err != nil || len(files) != 5 {
		t.Fatalf("examples: %v %v", files, err)
	}
	seen := map[string]bool{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		res, err := Read(strings.NewReader(string(b)), ReadOptions{Vendor: "example"})
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if res.Assessment != "complete" || len(res.Findings) == 0 {
			t.Fatalf("%s: assessment %q with %d findings", f, res.Assessment, len(res.Findings))
		}
		for _, fd := range res.Findings {
			for _, a := range fd.Algorithms {
				qv, ok := want[a.Name]
				if !ok {
					continue
				}
				seen[a.Name] = true
				if a.QuantumVulnerable != qv {
					t.Errorf("%s: %s quantum-vulnerable = %v, want %v", f, a.Name, a.QuantumVulnerable, qv)
				}
				if qv && !fd.QuantumVulnerable {
					t.Errorf("%s: finding %s holds %s but is not quantum-vulnerable", f, fd.Location, a.Name)
				}
			}
		}
	}
	for name := range want {
		if !seen[name] {
			t.Errorf("%s not found in any example", name)
		}
	}
}
