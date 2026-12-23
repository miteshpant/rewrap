// Package cbom exports scan results as a CycloneDX 1.6 Cryptographic Bill of
// Materials (CBOM): every algorithm, certificate and key found, the files
// that use them, and each algorithm's NIST quantum security level (0 means
// quantum-vulnerable or broken).
package cbom

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

type algorithmProperties struct {
	Primitive                string   `json:"primitive"`
	ParameterSetIdentifier   string   `json:"parameterSetIdentifier,omitempty"`
	CryptoFunctions          []string `json:"cryptoFunctions,omitempty"`
	NISTQuantumSecurityLevel int      `json:"nistQuantumSecurityLevel"`
}

type certificateProperties struct {
	SubjectName         string `json:"subjectName,omitempty"`
	IssuerName          string `json:"issuerName,omitempty"`
	NotValidAfter       string `json:"notValidAfter,omitempty"`
	SubjectPublicKeyRef string `json:"subjectPublicKeyRef,omitempty"`
	CertificateFormat   string `json:"certificateFormat"`
}

type relatedMaterial struct {
	Type         string `json:"type"`
	AlgorithmRef string `json:"algorithmRef,omitempty"`
	State        string `json:"state,omitempty"`
}

type cryptoProperties struct {
	AssetType                       string                 `json:"assetType"`
	AlgorithmProperties             *algorithmProperties   `json:"algorithmProperties,omitempty"`
	CertificateProperties           *certificateProperties `json:"certificateProperties,omitempty"`
	RelatedCryptoMaterialProperties *relatedMaterial       `json:"relatedCryptoMaterialProperties,omitempty"`
}

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type component struct {
	Type             string            `json:"type"`
	BOMRef           string            `json:"bom-ref"`
	Name             string            `json:"name"`
	Description      string            `json:"description,omitempty"`
	CryptoProperties *cryptoProperties `json:"cryptoProperties,omitempty"`
	Properties       []property        `json:"properties,omitempty"`
}

type dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

type bom struct {
	BOMFormat    string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	SerialNumber string       `json:"serialNumber"`
	Version      int          `json:"version"`
	Metadata     any          `json:"metadata"`
	Components   []component  `json:"components"`
	Dependencies []dependency `json:"dependencies"`
}

func uuid() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

var norm = regexp.MustCompile(`[^A-Z0-9]`)
var num = regexp.MustCompile(`\d+`)

// Level returns the NIST post-quantum security category (0-5) of an algorithm.
func Level(a algo.Info) int {
	if a.QuantumVulnerable || a.Risk >= algo.RiskHigh {
		return 0
	}
	n := norm.ReplaceAllString(strings.ToUpper(a.Name), "")
	has := func(s string) bool { return strings.Contains(n, s) }
	switch {
	// Composite keys named without their parameter set: the lowest level
	// any composite of that kind has (ML-DSA-44, ML-KEM-768), never 0,
	// which a CBOM reads as quantum-vulnerable (QA SCAN-14).
	case has("MLDSAHYBRID"):
		return 2
	case has("MLKEMHYBRID"):
		return 3
	case has("MLKEM512"):
		return 1
	case has("MLKEM768"):
		return 3
	case has("MLKEM1024"):
		return 5
	case has("MLDSA44"):
		return 2
	case has("MLDSA65"):
		return 3
	case has("MLDSA87"):
		return 5
	case has("SLHDSA"), has("SPHINCS"):
		// Level by parameter set: 128 → 1, 192 → 3, 256 → 5 (QA SCAN-14).
		switch {
		case has("256"):
			return 5
		case has("192"):
			return 3
		}
		return 1
	case has("KYBER512"):
		return 1
	case has("KYBER768"):
		return 3
	case has("KYBER1024"):
		return 5
	case strings.HasPrefix(strings.ToLower(a.Name), "kms:"):
		if a.Kind == algo.Symmetric {
			return 5 // symmetric AES-256 inside the KMS
		}
		return 0 // the KMS key type is not known
	case has("AES128"), has("AES-128"):
		return 1
	case has("AES192"):
		return 3
	case has("AES256"), has("CHACHA20"), has("WINZIPAES"):
		return 5
	case has("SHA384"), has("SHA3384"):
		return 4
	case has("SHA512"), has("SHA3512"):
		return 5
	case has("SHA256"), has("SHA3256"):
		return 2
	}
	return 0
}

// Primitive maps an algorithm to a CycloneDX primitive.
func Primitive(a algo.Info) string {
	n := norm.ReplaceAllString(strings.ToUpper(a.Name), "")
	has := func(subs ...string) bool {
		for _, s := range subs {
			if strings.Contains(n, s) {
				return true
			}
		}
		return false
	}
	switch {
	case has("MLKEM", "KYBER"):
		return "kem"
	case a.Kind == algo.Signature:
		return "signature"
	case has("ECDH", "X25519", "X448", "DIFFIEHELLMAN") || n == "DH":
		return "key-agree"
	case a.Kind == algo.Asymmetric:
		return "pke"
	case has("EVPBYTESTOKEY", "PBKDF", "SCRYPT", "HKDF"):
		return "kdf"
	case a.Kind == algo.Hash:
		return "hash"
	case strings.HasPrefix(strings.ToLower(a.Name), "kms:"), has("GCM", "POLY1305", "OCB", "CCM", "HMAC"):
		return "ae"
	case has("RC4", "CHACHA20"):
		return "stream-cipher"
	case a.Kind == algo.Symmetric:
		return "block-cipher"
	}
	return "other"
}

var pqParamSet = regexp.MustCompile(`(MLDSA|MLKEM|KYBER)(44|65|87|512|768|1024)`)

func paramSet(name string) string {
	// Post-quantum parameter sets by name; curve and cipher names whose
	// digits are not a parameter set (Ed25519, X448, ChaCha20-Poly1305)
	// get none (QA SCAN-14).
	n := norm.ReplaceAllString(strings.ToUpper(name), "")
	if m := pqParamSet.FindStringSubmatch(n); m != nil {
		return m[2]
	}
	if i := strings.Index(strings.ToUpper(name), "SLH-DSA-"); i >= 0 {
		return name[i+len("SLH-DSA-"):]
	}
	if strings.Contains(n, "25519") || strings.Contains(n, "448") || strings.Contains(n, "CHACHA20") || strings.Contains(n, "POLY1305") {
		return ""
	}
	for _, m := range num.FindAllString(name, -1) {
		if len(m) >= 3 {
			return m
		}
	}
	return ""
}

// drillProps turns a crypto-agility drill's labels (drill:switch_path and
// the rest, set by rewrap drill --format cyclonedx) into properties, in a
// stable order. Findings from a plain scan have none.
func drillProps(f scan.Finding) []property {
	var keys []string
	for k := range f.Labels {
		if strings.HasPrefix(k, "drill:") {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	out := make([]property, 0, len(keys))
	for _, k := range keys {
		out = append(out, property{"rewrap:" + k, f.Labels[k]})
	}
	return out
}

// Write renders one or more scans as a single CBOM.
func Write(w io.Writer, results ...*scan.Result) error {
	comps := map[string]component{}
	deps := map[string]map[string]bool{}
	add := func(c component) {
		if _, ok := comps[c.BOMRef]; !ok {
			comps[c.BOMRef] = c
		}
	}
	depend := func(from, to string) {
		if deps[from] == nil {
			deps[from] = map[string]bool{}
		}
		deps[from][to] = true
	}
	tool := struct{ name, version string }{"rewrap", "dev"}
	ts := time.Now().UTC()
	for _, r := range results {
		if r.Version != "" {
			tool.version = r.Version
		}
		if !r.Finished.IsZero() {
			ts = r.Finished
		}
		for _, f := range r.Findings {
			fileRef := "file:" + f.Location
			add(component{Type: "file", BOMRef: fileRef, Name: f.Location, Description: f.Format,
				Properties: append([]property{{"rewrap:risk", f.Risk.String()}, {"rewrap:quantumVulnerable", fmt.Sprint(f.QuantumVulnerable)}, {"rewrap:migrate", f.Migrate}}, drillProps(f)...)})
			var firstAlgo string
			for _, a := range f.Algorithms {
				ref := "algorithm:" + a.Name
				if firstAlgo == "" {
					firstAlgo = ref
				}
				add(component{Type: "cryptographic-asset", BOMRef: ref, Name: a.Name, Description: a.Advice,
					CryptoProperties: &cryptoProperties{AssetType: "algorithm", AlgorithmProperties: &algorithmProperties{
						Primitive: Primitive(a), ParameterSetIdentifier: paramSet(a.Name), NISTQuantumSecurityLevel: Level(a)}}})
				depend(fileRef, ref)
			}
			switch f.Format {
			case scan.FormatCertificate:
				ref := "certificate:" + f.Location
				add(component{Type: "cryptographic-asset", BOMRef: ref, Name: f.Labels["subject"],
					CryptoProperties: &cryptoProperties{AssetType: "certificate", CertificateProperties: &certificateProperties{
						SubjectName: f.Labels["subject"], IssuerName: f.Labels["issuer"], NotValidAfter: f.Labels["not_after"],
						SubjectPublicKeyRef: firstAlgo, CertificateFormat: "X.509"}}})
				depend(fileRef, ref)
			case scan.FormatPrivateKey, scan.FormatSSHKey, scan.FormatOpenPGPKey, scan.FormatPublicKey:
				typ := "private-key"
				if f.Format == scan.FormatPublicKey {
					typ = "public-key"
				}
				ref := typ + ":" + f.Location
				add(component{Type: "cryptographic-asset", BOMRef: ref, Name: typ + " in " + f.Location, Description: f.Detail,
					CryptoProperties: &cryptoProperties{AssetType: "related-crypto-material",
						RelatedCryptoMaterialProperties: &relatedMaterial{Type: typ, AlgorithmRef: firstAlgo, State: "active"}}})
				depend(fileRef, ref)
			}
		}
	}
	out := bom{
		BOMFormat: "CycloneDX", SpecVersion: "1.6", SerialNumber: uuid(), Version: 1,
		Metadata: map[string]any{
			"timestamp": ts.Format(time.RFC3339),
			"tools":     map[string]any{"components": []map[string]string{{"type": "application", "name": tool.name, "version": tool.version}}},
		},
		Components:   []component{},
		Dependencies: []dependency{},
	}
	for _, c := range comps {
		out.Components = append(out.Components, c)
	}
	sort.Slice(out.Components, func(i, j int) bool { return out.Components[i].BOMRef < out.Components[j].BOMRef })
	for ref, set := range deps {
		d := dependency{Ref: ref}
		for to := range set {
			d.DependsOn = append(d.DependsOn, to)
		}
		sort.Strings(d.DependsOn)
		out.Dependencies = append(out.Dependencies, d)
	}
	sort.Slice(out.Dependencies, func(i, j int) bool { return out.Dependencies[i].Ref < out.Dependencies[j].Ref })
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

// WriteFiles renders scans as a CycloneDX 1.6 BOM of file components only,
// each carrying its cryptography in properties (algorithms, risk, whether
// it is quantum-vulnerable, the lowest NIST quantum security level). It is
// for tools that cannot read cryptographic-asset components: Dependency-
// Track 4, for example, rejects a whole BOM that contains one.
func WriteFiles(w io.Writer, results ...*scan.Result) error {
	files := map[string]component{}
	tool := struct{ name, version string }{"rewrap", "dev"}
	ts := time.Now().UTC()
	for _, r := range results {
		if r.Version != "" {
			tool.version = r.Version
		}
		if !r.Finished.IsZero() {
			ts = r.Finished
		}
		for _, f := range r.Findings {
			var names []string
			level := -1
			for _, a := range f.Algorithms {
				names = append(names, a.Name)
				if l := Level(a); level < 0 || l < level {
					level = l
				}
			}
			props := []property{
				{"rewrap:format", f.Format},
				{"rewrap:risk", f.Risk.String()},
				{"rewrap:quantumVulnerable", fmt.Sprint(f.QuantumVulnerable)},
				{"rewrap:algorithms", strings.Join(names, ", ")},
			}
			if level >= 0 {
				props = append(props, property{"rewrap:nistQuantumSecurityLevel", fmt.Sprint(level)})
			}
			if f.Migrate != "" {
				props = append(props, property{"rewrap:migrate", f.Migrate})
			}
			for _, k := range []string{"subject", "issuer", "not_after"} {
				if v := f.Labels[k]; v != "" {
					props = append(props, property{"rewrap:certificate:" + k, v})
				}
			}
			if f.Advice != "" {
				props = append(props, property{"rewrap:advice", f.Advice})
			}
			props = append(props, drillProps(f)...)
			files["file:"+f.Location] = component{Type: "file", BOMRef: "file:" + f.Location, Name: f.Location, Description: f.Format, Properties: props}
		}
	}
	out := bom{
		BOMFormat: "CycloneDX", SpecVersion: "1.6", SerialNumber: uuid(), Version: 1,
		Metadata: map[string]any{
			"timestamp": ts.Format(time.RFC3339),
			"tools":     map[string]any{"components": []map[string]string{{"type": "application", "name": tool.name, "version": tool.version}}},
		},
		Components:   []component{},
		Dependencies: []dependency{},
	}
	for _, c := range files {
		out.Components = append(out.Components, c)
	}
	sort.Slice(out.Components, func(i, j int) bool { return out.Components[i].BOMRef < out.Components[j].BOMRef })
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}
