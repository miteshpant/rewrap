package cbom

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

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
		AlgorithmProperties *struct {
			Primitive                string `json:"primitive"`
			NISTQuantumSecurityLevel *int   `json:"nistQuantumSecurityLevel"`
		} `json:"algorithmProperties"`
	} `json:"cryptoProperties"`
	Components []inComponent `json:"components"`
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
		return c.Type == "cryptographic-asset" && c.CryptoProperties != nil && c.CryptoProperties.AssetType == "algorithm"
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
				algos = append(algos, classify(c))
				used[ref] = true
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
			add(base+"/"+label(c), []algo.Info{classify(c)}, "cryptographic asset declared in the supplier's CBOM")
		}
	}
	res.Summary.Objects = res0
	res.Finish()
	if strings.HasSuffix(res.Source, "://") {
		res.Source = "cbom"
	}
	return res, nil
}
