package cbom

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

// ReadOptions tune CBOM import.
type ReadOptions struct {
	Vendor string // who supplied the CBOM; becomes part of each location
}

type inComponent struct {
	Type             string `json:"type"`
	BOMRef           string `json:"bom-ref"`
	Name             string `json:"name"`
	Version          string `json:"version"`
	CryptoProperties *struct {
		AssetType           string `json:"assetType"`
		OID                 string `json:"oid"`
		AlgorithmProperties *struct {
			Primitive                string `json:"primitive"`
			NISTQuantumSecurityLevel *int   `json:"nistQuantumSecurityLevel"`
		} `json:"algorithmProperties"`
		ProtocolProperties *struct {
			Type    string `json:"type"`
			Version string `json:"version"`
		} `json:"protocolProperties"`
		CertificateProperties *struct {
			SignatureAlgorithmRef string       `json:"signatureAlgorithmRef"`
			SubjectPublicKeyRef   string       `json:"subjectPublicKeyRef"`
			NotValidAfter         string       `json:"notValidAfter"`
			Related               []relatedRef `json:"relatedCryptographicAssets"` // CycloneDX 1.6's newer form
		} `json:"certificateProperties"`
		RelatedCryptoMaterialProperties *struct {
			Type         string       `json:"type"`
			AlgorithmRef string       `json:"algorithmRef"`
			Related      []relatedRef `json:"relatedCryptographicAssets"`
		} `json:"relatedCryptoMaterialProperties"`
	} `json:"cryptoProperties"`
	Components []inComponent `json:"components"`
}

type relatedRef struct {
	Ref  string `json:"ref"`
	Type string `json:"type"`
}

// keyOIDs names public-key algorithms by OID, for keys a CBOM lists
// without a reference to their algorithm.
var keyOIDs = map[string]string{
	"1.2.840.113549.1.1.1": "RSA",
	"1.2.840.10045.2.1":    "ECDSA",
	"1.2.840.10040.4.1":    "DSA",
	"1.3.101.110":          "X25519",
	"1.3.101.111":          "X448",
	"1.3.101.112":          "Ed25519",
	"1.3.101.113":          "Ed448",
}

type inBOM struct {
	BOMFormat string `json:"bomFormat"`
	Metadata  struct {
		Component *inComponent `json:"component"`
	} `json:"metadata"`
	Components   []inComponent `json:"components"`
	Dependencies []struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn"`
	} `json:"dependencies"`
}

func label(c inComponent) string {
	if c.Version != "" {
		return c.Name + " " + c.Version
	}
	return c.Name
}

// classify uses Rewrap's classifier and falls back to the CBOM's declared
// NIST quantum security level for names it does not know.
func classify(c inComponent) algo.Info {
	a := algo.Classify(c.Name)
	if a.Kind != algo.Unknown || c.CryptoProperties == nil || c.CryptoProperties.AlgorithmProperties == nil {
		return a
	}
	ap := c.CryptoProperties.AlgorithmProperties
	if ap.NISTQuantumSecurityLevel == nil || *ap.NISTQuantumSecurityLevel > 0 {
		return a
	}
	switch ap.Primitive {
	case "pke", "signature", "key-agree", "kem":
		a.Kind, a.QuantumVulnerable, a.Risk = algo.Asymmetric, true, algo.RiskHigh
		if ap.Primitive == "signature" {
			a.Kind = algo.Signature
		}
		a.Advice = "Declared not quantum-secure (NIST level 0) in the supplier's CBOM: ask the supplier for its post-quantum replacement."
	}
	return a
}

// validVendor reports whether a vendor id can be part of a location.
func validVendor(v string) bool {
	if len(v) > 64 || strings.ContainsAny(v, "/\\") {
		return false
	}
	for _, r := range v {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// Read imports a CycloneDX CBOM (for example from a supplier) as scan
// findings. Each component that depends on cryptographic assets becomes a
// finding listing them; assets nothing depends on become findings of their
// own. Locations look like cbom://<vendor>/<product>/<component>.
func Read(r io.Reader, o ReadOptions) (*scan.Result, error) {
	var b inBOM
	if err := json.NewDecoder(io.LimitReader(r, 64<<20)).Decode(&b); err != nil {
		return nil, fmt.Errorf("cbom: %w", err)
	}
	if b.BOMFormat != "CycloneDX" {
		return nil, errors.New("cbom: not a CycloneDX document")
	}
	if !validVendor(o.Vendor) {
		return nil, fmt.Errorf("cbom: vendor %q: at most 64 printable characters, without / or \\", o.Vendor)
	}
	base := "cbom://" + o.Vendor
	if b.Metadata.Component != nil && b.Metadata.Component.Name != "" {
		base += "/" + label(*b.Metadata.Component)
	}
	all := map[string]inComponent{}
	var walk func([]inComponent)
	walk = func(cs []inComponent) {
		for _, c := range cs {
			if c.BOMRef != "" {
				all[c.BOMRef] = c
			}
			walk(c.Components)
		}
	}
	walk(b.Components)
	res0 := len(all)
	isAlgo := func(c inComponent) bool {
		return c.Type == "cryptographic-asset" && c.CryptoProperties != nil
	}
	// assetInfos turns any cryptographic asset into algorithms: algorithms
	// directly; protocols by version; certificates and keys through the
	// algorithms they reference.
	var assetInfos func(c inComponent, depth int) []algo.Info
	assetInfos = func(c inComponent, depth int) []algo.Info {
		cp := c.CryptoProperties
		// ref resolves a reference: an algorithm directly, a key through
		// its own algorithm.
		ref := func(r string) []algo.Info {
			a, ok := all[r]
			if !ok || a.CryptoProperties == nil || depth > 3 {
				return nil
			}
			switch a.CryptoProperties.AssetType {
			case "algorithm":
				return []algo.Info{classify(a)}
			case "related-crypto-material":
				return assetInfos(a, depth+1)
			}
			return nil
		}
		refs := func(rs []relatedRef) []algo.Info {
			var out []algo.Info
			for _, r := range rs {
				out = append(out, ref(r.Ref)...)
			}
			return out
		}
		// byName classifies a key by its name, else its OID.
		byName := func() []algo.Info {
			if a := algo.Classify(c.Name); a.Kind != algo.Unknown {
				return []algo.Info{a}
			}
			if n := keyOIDs[cp.OID]; n != "" {
				return []algo.Info{algo.Classify(n)}
			}
			return []algo.Info{classify(c)}
		}
		switch cp.AssetType {
		case "protocol":
			if pp := cp.ProtocolProperties; pp != nil {
				name := strings.ToUpper(pp.Type) + " " + pp.Version
				if strings.EqualFold(pp.Type, "tls") || strings.EqualFold(pp.Type, "ssl") {
					name = "TLS " + pp.Version
					if strings.EqualFold(pp.Type, "ssl") {
						name = "SSL " + pp.Version
					}
				}
				return []algo.Info{algo.Classify(name)}
			}
		case "certificate":
			if pr := cp.CertificateProperties; pr != nil {
				out := append(ref(pr.SignatureAlgorithmRef), ref(pr.SubjectPublicKeyRef)...)
				out = append(out, refs(pr.Related)...)
				if t, err := time.Parse(time.RFC3339, pr.NotValidAfter); err == nil && t.Before(time.Now()) {
					out = append(out, algo.Info{Name: "expired certificate " + c.Name, Kind: algo.Unknown, Risk: algo.RiskMedium, Advice: "The supplier's CBOM lists an expired certificate."})
				}
				return out
			}
		case "related-crypto-material":
			if pr := cp.RelatedCryptoMaterialProperties; pr != nil {
				if out := append(ref(pr.AlgorithmRef), refs(pr.Related)...); len(out) > 0 {
					return out
				}
			}
			return byName()
		}
		return []algo.Info{classify(c)}
	}
	res := &scan.Result{Tool: "rewrap", Version: scan.ToolVersion, Source: "cbom://" + o.Vendor, Started: time.Now().UTC(),
		Summary: scan.Summary{ByRisk: map[string]int{}, ByFormat: map[string]int{}, ByMigrate: map[string]int{}}}
	used := map[string]bool{}
	add := func(loc string, algos []algo.Info, detail string) {
		f := scan.Finding{Location: loc, Format: "CBOM component", Algorithms: algos, Detail: detail, Migrate: scan.MigrateManual,
			Labels: map[string]string{"source": "cbom"}}
		if o.Vendor != "" {
			f.Labels["vendor"] = o.Vendor
		}
		var advice []string
		for _, a := range algos {
			if a.Risk > f.Risk {
				f.Risk = a.Risk
			}
			if a.QuantumVulnerable {
				f.QuantumVulnerable = true
			}
			if a.Advice != "" {
				advice = append(advice, a.Advice)
			}
		}
		if len(advice) > 0 {
			f.Advice = advice[0]
		}
		res.Add(f, algo.RiskNone)
	}
	sort.SliceStable(b.Dependencies, func(i, j int) bool { return b.Dependencies[i].Ref < b.Dependencies[j].Ref })
	for _, d := range b.Dependencies {
		from, ok := all[d.Ref]
		if !ok || isAlgo(from) {
			continue
		}
		var algos []algo.Info
		for _, ref := range d.DependsOn {
			if c, ok := all[ref]; ok && isAlgo(c) {
				algos = append(algos, assetInfos(c, 0)...)
				used[ref] = true
				if cp := c.CryptoProperties; cp.CertificateProperties != nil {
					used[cp.CertificateProperties.SignatureAlgorithmRef], used[cp.CertificateProperties.SubjectPublicKeyRef] = true, true
					for _, r := range cp.CertificateProperties.Related {
						used[r.Ref] = true
					}
				} else if cp.RelatedCryptoMaterialProperties != nil {
					used[cp.RelatedCryptoMaterialProperties.AlgorithmRef] = true
					for _, r := range cp.RelatedCryptoMaterialProperties.Related {
						used[r.Ref] = true
					}
				}
			}
		}
		if len(algos) > 0 {
			add(base+"/"+label(from), algos, "from the supplier's CBOM ("+from.Type+")")
		}
	}
	refs := make([]string, 0, len(all))
	for ref := range all {
		refs = append(refs, ref)
	}
	sort.Strings(refs)
	for _, ref := range refs {
		if c := all[ref]; isAlgo(c) && !used[ref] {
			add(base+"/"+label(c), assetInfos(c, 0), "cryptographic asset declared in the supplier's CBOM")
		}
	}
	res.Summary.Objects = res0
	res.Finish()
	if strings.HasSuffix(res.Source, "://") {
		res.Source = "cbom"
	}
	return res, nil
}
