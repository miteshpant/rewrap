// Package compliance maps the cryptographic inventory to framework
// requirements (NIST PQC transition, CNSA 2.0, PCI DSS 4.0, DORA) and
// produces evidence reports for assessors. It is an aid for assessments,
// not an attestation.
//
// SPDX-License-Identifier: AGPL-3.0-only (see ee/LICENSE).
package compliance

import (
	_ "embed"
	"fmt"
	"html/template"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/kem"
	"github.com/miteshpant/rewrap/pkg/policy"
	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/server/api"
)

// Control statuses.
const (
	StatusPass = "pass"
	StatusFail = "fail"
	StatusWarn = "warn"
	StatusNA   = "not assessed"
)

// Disclaimer appears on every report.
const Disclaimer = "This report maps scan evidence to framework requirements to help assessors. It is not an attestation of compliance."

// Pack describes a framework.
type Pack struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	Reference string `json:"reference"`
}

// Control is one evaluated requirement.
type Control struct {
	ID        string   `json:"id"`
	Title     string   `json:"title"`
	Reference string   `json:"reference"`
	Status    string   `json:"status"`
	Detail    string   `json:"detail"`
	Count     int      `json:"count"`
	Examples  []string `json:"examples,omitempty"`
}

// Report is an evaluated pack.
type Report struct {
	Pack       Pack           `json:"pack"`
	Generated  time.Time      `json:"generated"`
	Sources    int            `json:"sources"`
	Findings   int            `json:"findings"`
	Controls   []Control      `json:"controls"`
	Summary    map[string]int `json:"summary"`
	Disclaimer string         `json:"disclaimer"`
}

// Input is the evidence evaluated.
type Input struct {
	Findings []scan.Finding
	Sources  []api.ScanSummary
	Policies *policy.Set
}

var packs = []Pack{
	{"nist-pqc", "NIST post-quantum transition", "NIST IR 8547 (draft): quantum-vulnerable algorithms deprecated after 2030, disallowed after 2035; FIPS 203/204/205"},
	{"cnsa-2.0", "NSA CNSA 2.0", "Commercial National Security Algorithm Suite 2.0: ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512"},
	{"pci-dss-4", "PCI DSS v4.0", "Requirements 3.5.1, 3.6, 4.2.1 and 12.3.3"},
	{"dora", "EU DORA", "Regulation (EU) 2022/2554 and RTS on ICT risk management (Commission Delegated Regulation (EU) 2024/1774), Articles 6 and 7"},
}

// Packs lists the available frameworks.
func Packs() []Pack { return append([]Pack(nil), packs...) }

// ---------------------------------------------------------------- predicates

type pred func(f scan.Finding) bool

func anyAlgo(test func(a algo.Info) bool) pred {
	return func(f scan.Finding) bool {
		for _, a := range f.Algorithms {
			if test(a) {
				return true
			}
		}
		return false
	}
}

var (
	qvKeyEstablishment = anyAlgo(func(a algo.Info) bool { return a.QuantumVulnerable && a.Kind == algo.Asymmetric })
	qvSignature        = anyAlgo(func(a algo.Info) bool { return a.QuantumVulnerable && a.Kind == algo.Signature })
	broken             = anyAlgo(func(a algo.Info) bool { return a.Risk == algo.RiskCritical })
	brokenStorage      = anyAlgo(func(a algo.Info) bool {
		return a.Risk >= algo.RiskHigh && !a.QuantumVulnerable && (a.Kind == algo.Symmetric || a.Kind == algo.Hash)
	})
	quantumVulnerable pred = func(f scan.Finding) bool { return f.QuantumVulnerable }
	// Typed labels set by the detectors; the detail-text checks keep scans
	// stored by older versions working.
	unencryptedKey pred = func(f scan.Finding) bool {
		return f.Labels["key_unencrypted"] == "yes" ||
			strings.Contains(f.Detail, "unencrypted private key") || strings.Contains(f.Detail, "unencrypted secret key") || strings.Contains(f.Detail, "hardcoded private key")
	}
	expiredCert pred = func(f scan.Finding) bool {
		return f.Labels["expired"] == "yes" || (f.Format == scan.FormatCertificate && strings.Contains(f.Detail, "expired"))
	}
)

func norm(s string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", "_", "", " ", "").Replace(s))
}

func matching(in Input, p pred) (int, []string) {
	n := 0
	var ex []string
	for _, f := range in.Findings {
		if p(f) {
			n++
			if len(ex) < 5 {
				ex = append(ex, f.Location)
			}
		}
	}
	return n, ex
}

// failIf builds a control that fails when any finding matches.
func failIf(in Input, id, title, ref string, p pred, failMsg, passMsg string) Control {
	n, ex := matching(in, p)
	c := Control{ID: id, Title: title, Reference: ref, Count: n, Examples: ex, Status: StatusPass, Detail: passMsg}
	if n > 0 {
		c.Status, c.Detail = StatusFail, fmt.Sprintf(failMsg, n)
	}
	return c
}

func inventoryControl(in Input, id, ref string, maxAge time.Duration) Control {
	c := Control{ID: id, Title: "A current cryptographic inventory exists", Reference: ref}
	if len(in.Sources) == 0 {
		c.Status, c.Detail = StatusFail, "No source has been scanned."
		return c
	}
	var stale []string
	for _, s := range in.Sources {
		if time.Since(s.Finished) > maxAge {
			stale = append(stale, s.Location)
		}
	}
	c.Count = len(stale)
	if len(stale) > 0 {
		c.Status, c.Examples = StatusFail, stale
		c.Detail = fmt.Sprintf("%d of %d sources were last scanned more than %d days ago.", len(stale), len(in.Sources), int(maxAge.Hours()/24))
		return c
	}
	noun := "sources"
	if len(in.Sources) == 1 {
		noun = "source"
	}
	c.Status, c.Detail = StatusPass, fmt.Sprintf("%d %s scanned within %d days.", len(in.Sources), noun, int(maxAge.Hours()/24))
	return c
}

// ---------------------------------------------------------------- packs

// qualify downgrades passes that rest on missing or incomplete evidence: a
// control never passes because nothing could be read.
func qualify(cs []Control, sources []api.ScanSummary) []Control {
	none, partial := 0, 0
	var gaps []string
	for _, s := range sources {
		switch s.Assessment {
		case "none":
			none++
			gaps = append(gaps, s.Location)
		case "partial":
			partial++
			gaps = append(gaps, s.Location)
		}
	}
	for i := range cs {
		if cs[i].Status != StatusPass {
			continue
		}
		switch {
		case len(sources) == 0 || none == len(sources):
			cs[i].Status = StatusNA
			cs[i].Detail = "No evidence: nothing could be scanned. " + cs[i].Detail
		case none+partial > 0:
			cs[i].Status = StatusWarn
			cs[i].Detail = fmt.Sprintf("Evidence incomplete: %d of %d sources had read errors, were truncated or could not be read, so this result may miss findings. %s",
				none+partial, len(sources), cs[i].Detail)
			cs[i].Examples = append(cs[i].Examples, gaps[:min(len(gaps), 5)]...)
		}
	}
	return cs
}

// Evaluate runs one pack.
func Evaluate(packID string, in Input) (*Report, error) {
	var pk *Pack
	for i := range packs {
		if packs[i].ID == packID {
			pk = &packs[i]
		}
	}
	if pk == nil {
		return nil, fmt.Errorf("compliance: unknown pack %q", packID)
	}
	if in.Policies == nil {
		in.Policies = policy.Builtin()
	}
	var cs []Control
	switch packID {
	case "nist-pqc":
		cs = nistPQC(in)
	case "cnsa-2.0":
		cs = cnsa(in)
	case "pci-dss-4":
		cs = pci(in)
	case "dora":
		cs = dora(in)
	}
	cs = qualify(cs, in.Sources)
	r := &Report{Pack: *pk, Generated: time.Now().UTC(), Sources: len(in.Sources), Findings: len(in.Findings),
		Controls: cs, Summary: map[string]int{}, Disclaimer: Disclaimer}
	for _, c := range cs {
		r.Summary[c.Status]++
	}
	return r, nil
}

func nistPQC(in Input) []Control {
	deprecated := func(f scan.Finding) bool {
		if f.Format != scan.FormatRWP {
			return false
		}
		p, ok := in.Policies.Get(f.Policy)
		return ok && p.Deprecated
	}
	return []Control{
		inventoryControl(in, "PQC-1", "NIST IR 8547 §4 (inventory as the first transition step)", 365*24*time.Hour),
		failIf(in, "PQC-2", "No quantum-vulnerable key establishment protects stored data", "NIST IR 8547 §4.1: RSA, ECDH and finite-field DH deprecated after 2030, disallowed after 2035",
			qvKeyEstablishment, "%d objects rely on quantum-vulnerable key establishment (RSA, ECDH, X25519, ElGamal). Migrate to ML-KEM (FIPS 203) or a hybrid.",
			"No quantum-vulnerable key establishment found."),
		failIf(in, "PQC-3", "No quantum-vulnerable signatures on long-lived artifacts", "NIST IR 8547 §4.2: RSA, ECDSA and EdDSA signatures deprecated after 2030, disallowed after 2035",
			qvSignature, "%d certificates, keys or artifacts use quantum-vulnerable signatures. Plan ML-DSA (FIPS 204) or SLH-DSA (FIPS 205).",
			"No quantum-vulnerable signatures found."),
		failIf(in, "PQC-4", "No algorithms that are already broken or disallowed", "NIST SP 800-131A Rev. 2 (3DES, SHA-1, RSA < 2048, DSA)",
			broken, "%d objects use algorithms that are broken or disallowed today (for example 3DES, RC4, MD5, ZipCrypto, RSA below 2048 bits).",
			"No broken or disallowed algorithms found."),
		failIf(in, "PQC-5", "No data remains under deprecated policies", "Organizational policy (crypto agility)",
			deprecated, "%d RWP objects are still under a deprecated policy. Run a migrate job to the current policy (re-encrypts with a fresh data key).",
			"No RWP objects under deprecated policies."),
	}
}

func cnsa(in Input) []Control {
	nonCNSAKem := anyAlgo(func(a algo.Info) bool {
		if a.Kind != algo.Asymmetric || strings.HasPrefix(strings.ToLower(a.Name), "kms:") {
			return false
		}
		return a.QuantumVulnerable || !strings.Contains(norm(a.Name), "MLKEM1024") || a.Name == kem.NameHybrid
	})
	nonAES256 := anyAlgo(func(a algo.Info) bool {
		if a.Kind != algo.Symmetric || strings.HasPrefix(strings.ToLower(a.Name), "kms:") {
			return false
		}
		return !strings.Contains(norm(a.Name), "AES256")
	})
	nonCNSASig := anyAlgo(func(a algo.Info) bool {
		n := norm(a.Name)
		return a.Kind == algo.Signature && !strings.Contains(n, "MLDSA87") && !strings.Contains(n, "LMS") && !strings.Contains(n, "XMSS")
	})
	weakHash := anyAlgo(func(a algo.Info) bool { return a.Kind == algo.Hash && a.Risk >= algo.RiskHigh })
	hash := failIf(in, "CNSA-4", "Hashing uses SHA-384 or SHA-512", "CNSA 2.0: SHA-384/512", weakHash,
		"%d objects use broken hashes (MD5, SHA-1).", "")
	if hash.Status == StatusPass {
		hash.Status, hash.Detail = StatusNA, "File scans cannot observe every hash choice; no broken hashes were found."
	}
	return []Control{
		failIf(in, "CNSA-1", "Key establishment uses ML-KEM-1024", "CNSA 2.0: ML-KEM-1024 (FIPS 203)", nonCNSAKem,
			"%d objects use key establishment other than ML-KEM-1024. Note: Rewrap's default hybrid (X25519 + ML-KEM-768) is post-quantum but does not meet CNSA 2.0, which requires ML-KEM-1024 for National Security Systems.",
			"All key establishment found uses ML-KEM-1024."),
		failIf(in, "CNSA-2", "Symmetric encryption uses AES-256", "CNSA 2.0: AES-256", nonAES256,
			"%d objects use symmetric encryption other than AES-256.", "All symmetric encryption found is AES-256."),
		failIf(in, "CNSA-3", "Signatures use ML-DSA-87, LMS or XMSS", "CNSA 2.0: ML-DSA-87 (FIPS 204), LMS/XMSS for firmware", nonCNSASig,
			"%d certificates or keys use signatures outside CNSA 2.0.", "All signatures found are CNSA 2.0 algorithms."),
		hash,
	}
}

func pci(in Input) []Control {
	transit := Control{ID: "PCI-4.2.1", Title: "Strong cryptography protects cardholder data in transit", Reference: "PCI DSS v4.0 Req. 4.2.1", Status: StatusNA,
		Detail: "Not assessed by file scans. Run TLS endpoint scans to cover this requirement."}
	tlsWeak := func(f scan.Finding) bool { return f.Format == "TLS endpoint" && f.Risk >= algo.RiskHigh }
	isTLS := func(f scan.Finding) bool { return f.Format == "TLS endpoint" }
	if n, _ := matching(in, isTLS); n > 0 {
		transit = failIf(in, transit.ID, transit.Title, transit.Reference, tlsWeak,
			"%d TLS endpoints offer weak protocol versions or cipher suites.", fmt.Sprintf("%d TLS endpoints scanned; none weak.", n))
	}
	return []Control{
		failIf(in, "PCI-3.5.1", "Stored data is rendered unreadable with strong cryptography", "PCI DSS v4.0 Req. 3.5.1", brokenStorage,
			"%d objects are protected by weak symmetric cryptography (for example 3DES, RC4, ZipCrypto, ECB).", "No weak symmetric cryptography found in stored data."),
		failIf(in, "PCI-3.6", "Cryptographic keys are protected", "PCI DSS v4.0 Req. 3.6.1", unencryptedKey,
			"%d private keys are stored unencrypted.", "No unencrypted private keys found."),
		transit,
		inventoryControl(in, "PCI-12.3.3", "PCI DSS v4.0 Req. 12.3.3: cipher suites and protocols documented and reviewed at least every 12 months", 365*24*time.Hour),
	}
}

func dora(in Input) []Control {
	pol := Control{ID: "DORA-6.1", Title: "An encryption and cryptographic controls policy is defined", Reference: "RTS (EU) 2024/1774 Art. 6(1)"}
	def, ok := in.Policies.Get(in.Policies.Default)
	switch {
	case !ok:
		pol.Status, pol.Detail = StatusFail, "No default policy is defined."
	case def.Deprecated || algo.Classify(def.KEM).QuantumVulnerable:
		pol.Status, pol.Detail = StatusWarn, fmt.Sprintf("The default policy %q uses quantum-vulnerable protection.", def.Name)
	default:
		pol.Status, pol.Detail = StatusPass, fmt.Sprintf("Default policy %q (%s); %d policies defined.", def.Name, def.KEM, len(in.Policies.Policies))
	}
	lifecycle := func(f scan.Finding) bool { return expiredCert(f) || unencryptedKey(f) }
	return []Control{
		pol,
		failIf(in, "DORA-6.2", "Cryptographic controls are updated for developments in cryptanalysis", "RTS (EU) 2024/1774 Art. 6(2)", quantumVulnerable,
			"%d objects still depend on quantum-vulnerable cryptography. Track the migration plan for these.", "No quantum-vulnerable cryptography found."),
		failIf(in, "DORA-7", "Keys and certificates are managed over their whole lifecycle", "RTS (EU) 2024/1774 Art. 7", lifecycle,
			"%d expired certificates or unencrypted private keys found.", "No expired certificates or unencrypted private keys found."),
		inventoryControl(in, "DORA-7.R", "RTS (EU) 2024/1774 Art. 7 (register of certificates and keys)", 365*24*time.Hour),
	}
}

// ---------------------------------------------------------------- HTML

//go:embed report.html.tmpl
var reportTmpl string

var tmpl = template.Must(template.New("r").Funcs(template.FuncMap{
	"cls": func(s string) string { return strings.ReplaceAll(s, " ", "-") },
}).Parse(reportTmpl))

// HTML writes a self-contained report.
func HTML(w io.Writer, r *Report) error { return tmpl.Execute(w, r) }

// Sorted returns controls failing first (for summaries).
func Sorted(cs []Control) []Control {
	out := append([]Control(nil), cs...)
	rank := map[string]int{StatusFail: 0, StatusWarn: 1, StatusNA: 2, StatusPass: 3}
	sort.SliceStable(out, func(i, j int) bool { return rank[out[i].Status] < rank[out[j].Status] })
	return out
}
