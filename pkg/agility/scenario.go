// SPDX-License-Identifier: FSL-1.1-ALv2

package agility

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

// Scenario is "what if": the algorithms or things to retire, what replaces
// them, and when. Built-in scenarios cover the common cases; a team can
// write its own as JSON.
type Scenario struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Summary string `json:"summary"`
	// Replace says what the affected cryptography moves to.
	Replace string `json:"replace"`
	// Retire lists what the scenario takes away: a finding is affected
	// when any rule matches it.
	Retire []Rule `json:"retire"`
	// Deadlines, by algorithm kind (asymmetric, signature, ...), as
	// YYYY-MM-DD. A finding's deadline is the earliest of its kinds'.
	Deadlines map[string]string `json:"deadlines,omitempty"`
	// HighValueOnly limits the scenario to systems marked high value in the
	// planning file (hva "yes" or FIPS 199 "high"), as US Executive Order
	// 14412 does.
	HighValueOnly bool `json:"high_value_only,omitempty"`
	// Params are values the person running the drill supplies, used as
	// {name} in rules.
	Params []Param `json:"params,omitempty"`
}

// Param is a value a scenario needs from the person running it.
type Param struct {
	Name     string `json:"name"`
	Help     string `json:"help"`
	Required bool   `json:"required,omitempty"`
}

// Rule matches findings. Every condition that is set must hold; within a
// list, any entry may match.
type Rule struct {
	// Algorithms: names or parts of names, compared without case,
	// spaces or punctuation ("ML-KEM" matches ML-KEM-768 and
	// X25519MLKEM768).
	Algorithms []string `json:"algorithms,omitempty"`
	// Kinds: asymmetric, signature, symmetric, hash or protocol.
	Kinds []string `json:"kinds,omitempty"`
	// QuantumVulnerable, when set, requires an algorithm with that verdict.
	QuantumVulnerable *bool `json:"quantum_vulnerable,omitempty"`
	// Formats: finding formats, exactly as reported ("X.509 certificate").
	Formats []string `json:"formats,omitempty"`
	// Contains: text the finding's location, detail or labels must
	// contain (without case). {param} is replaced by its value; a rule
	// whose parameter is not given ignores this condition.
	Contains string `json:"contains,omitempty"`
}

func yes() *bool { b := true; return &b }

var (
	certFormats = []string{scan.FormatCertificate, scan.FormatCSR, scan.FormatCRL, "Cloud certificate",
		"cert-manager Certificate", "Kubernetes Ingress TLS", "Windows certificate store", "AD CS certificate template"}
	quantumRule = Rule{QuantumVulnerable: yes(), Kinds: []string{string(algo.Asymmetric), string(algo.Signature)}}
)

var builtins = []Scenario{
	{
		ID:      "quantum",
		Name:    "A quantum computer breaks RSA and elliptic curves",
		Summary: "Every key exchange, public-key encryption and signature based on RSA, Diffie-Hellman or elliptic curves is broken.",
		Replace: "Hybrid ML-KEM (X25519MLKEM768) for key exchange and encryption; ML-DSA or SLH-DSA, hybrid where supported, for signatures.",
		Retire:  []Rule{quantumRule},
	},
	{
		ID:            "federal-2030",
		Name:          "US Executive Order 14412 deadlines",
		Summary:       "High-value systems must use post-quantum key establishment by the end of 2030 and post-quantum signatures by the end of 2031.",
		Replace:       "ML-KEM (FIPS 203) for key establishment; ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for signatures.",
		Retire:        []Rule{quantumRule},
		Deadlines:     map[string]string{string(algo.Asymmetric): "2030-12-31", string(algo.Signature): "2031-12-31"},
		HighValueOnly: true,
	},
	{
		ID:      "nist-2027",
		Name:    "NIST's 2027 cutoff for small elliptic curves",
		Summary: "NIST's schedule of December 30, 2026 deprecates elliptic curves smaller than 384 bits (P-256, X25519, Ed25519) now and disallows them after December 31, 2027, except to verify old signatures and recompute keys for data already protected.",
		Replace: "Hybrid ML-KEM (X25519MLKEM768) for key exchange; ML-DSA (FIPS 204) or SLH-DSA (FIPS 205), hybrid where supported, for signatures. P-384 is only a stopgap: NIST deprecates it after 2028.",
		Retire: []Rule{{QuantumVulnerable: yes(), Kinds: []string{string(algo.Asymmetric), string(algo.Signature)},
			Algorithms: []string{"P-192", "P-224", "P-256", "secp192", "secp224", "secp256", "prime192", "prime256",
				"brainpoolP160", "brainpoolP192", "brainpoolP224", "brainpoolP256", "25519"}}},
		Deadlines: map[string]string{string(algo.Asymmetric): "2027-12-31", string(algo.Signature): "2027-12-31"},
	},
	{
		ID:      "lattice",
		Name:    "Lattice cryptography is weakened",
		Summary: "ML-KEM and ML-DSA (and the Kyber and Dilithium drafts) can no longer be trusted on their own.",
		Replace: "Keep the classical half of hybrids; add a non-lattice KEM (HQC once standardized) and SLH-DSA for signatures.",
		Retire:  []Rule{{Algorithms: []string{"ML-KEM", "Kyber", "ML-DSA", "Dilithium", "FN-DSA", "Falcon"}}},
	},
	{
		ID:      "ca-compromise",
		Name:    "A certificate authority is compromised",
		Summary: "Every certificate issued under one CA must be reissued under a new chain.",
		Replace: "Certificates from a new CA (or a new intermediate), and the new chain in every trust store.",
		Retire:  []Rule{{Formats: certFormats, Contains: "{issuer}"}},
		Params:  []Param{{Name: "issuer", Help: "part of the CA's name, as in the certificates' issuer (all certificates if not given)"}},
	},
	{
		ID:      "library-flaw",
		Name:    "A flaw in a cryptographic library",
		Summary: "One library has a vulnerability: every copy must be upgraded.",
		Replace: "The fixed version of the library.",
		Retire:  []Rule{{Formats: []string{"Cryptographic library"}, Contains: "{library}"}},
		Params:  []Param{{Name: "library", Help: "the library's name, as in the findings (openssl, boringssl, bouncycastle...)", Required: true}},
	},
	{
		ID:      "legacy",
		Name:    "Legacy cryptography is removed",
		Summary: "SHA-1, MD5, DES and 3DES, RC4, RSA below 2048 bits, SSL and TLS before 1.2 are switched off.",
		Replace: "SHA-256 or SHA-3, AES-256-GCM, RSA-3072 or better (post-quantum where possible), TLS 1.2 and 1.3 only.",
		Retire: []Rule{{Algorithms: []string{"SHA-1", "SHA1", "MD5", "MD4", "3DES", "DES-EDE", "TDEA", "DES-CBC", "RC4", "RC2",
			"RSA-512", "RSA-768", "RSA-1024", "SSLv2", "SSLv3", "SSL 3.0", "SSL 2.0", "TLS 1.0", "TLS1.0", "TLSv1.0", "TLS 1.1", "TLS1.1", "TLSv1.1"}}},
	},
}

// Builtins returns the built-in scenarios.
func Builtins() []Scenario {
	out := make([]Scenario, len(builtins))
	copy(out, builtins)
	return out
}

// Builtin returns the built-in scenario with this ID.
func Builtin(id string) (Scenario, bool) {
	for _, s := range builtins {
		if s.ID == id {
			return s, true
		}
	}
	return Scenario{}, false
}

var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

var kinds = map[string]bool{string(algo.Asymmetric): true, string(algo.Signature): true, string(algo.Symmetric): true,
	string(algo.Hash): true, string(algo.Protocol): true, string(algo.Unknown): true}

// ParseScenario reads and checks a scenario written as JSON.
func ParseScenario(b []byte) (Scenario, error) {
	var s Scenario
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return s, fmt.Errorf("scenario: %w", err)
	}
	return s, s.Validate()
}

// Validate reports every problem in a scenario.
func (s Scenario) Validate() error {
	var errs []error
	if !idPattern.MatchString(s.ID) {
		errs = append(errs, fmt.Errorf("id %q: use lower-case letters, digits and hyphens", s.ID))
	}
	if strings.TrimSpace(s.Name) == "" {
		errs = append(errs, errors.New("name is required"))
	}
	if len(s.Retire) == 0 {
		errs = append(errs, errors.New("retire needs at least one rule"))
	}
	params := map[string]bool{}
	for _, p := range s.Params {
		if !idPattern.MatchString(p.Name) {
			errs = append(errs, fmt.Errorf("param %q: use lower-case letters, digits and hyphens", p.Name))
		}
		params[p.Name] = true
	}
	for i, r := range s.Retire {
		if len(r.Algorithms) == 0 && len(r.Kinds) == 0 && r.QuantumVulnerable == nil && len(r.Formats) == 0 && r.Contains == "" {
			errs = append(errs, fmt.Errorf("retire[%d] matches everything: set algorithms, kinds, quantum_vulnerable, formats or contains", i))
		}
		for _, k := range r.Kinds {
			if !kinds[k] {
				errs = append(errs, fmt.Errorf("retire[%d]: unknown kind %q", i, k))
			}
		}
		for _, m := range placeholder.FindAllStringSubmatch(r.Contains, -1) {
			if !params[m[1]] {
				errs = append(errs, fmt.Errorf("retire[%d]: {%s} is not a declared param", i, m[1]))
			}
		}
	}
	for k, d := range s.Deadlines {
		if !kinds[k] {
			errs = append(errs, fmt.Errorf("deadlines: unknown kind %q", k))
		}
		if _, err := time.Parse("2006-01-02", d); err != nil {
			errs = append(errs, fmt.Errorf("deadlines.%s: %q is not YYYY-MM-DD", k, d))
		}
	}
	return errors.Join(errs...)
}

var placeholder = regexp.MustCompile(`\{([a-z0-9-]+)\}`)

// Bind fills in the scenario's parameters and returns a matcher. It fails
// if a required parameter is missing or an unknown one is given.
func (s Scenario) Bind(params map[string]string) (*Matcher, error) {
	known := map[string]bool{}
	for _, p := range s.Params {
		known[p.Name] = true
		if p.Required && strings.TrimSpace(params[p.Name]) == "" {
			return nil, fmt.Errorf("scenario %s needs %s: %s", s.ID, p.Name, p.Help)
		}
	}
	var unknown []string
	for k := range params {
		if !known[k] {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return nil, fmt.Errorf("scenario %s takes no %s", s.ID, strings.Join(unknown, ", "))
	}
	m := &Matcher{s: s}
	for _, r := range s.Retire {
		br := boundRule{r: r, kinds: map[string]bool{}, formats: map[string]bool{}}
		for _, a := range r.Algorithms {
			br.names = append(br.names, norm(a))
		}
		for _, k := range r.Kinds {
			br.kinds[k] = true
		}
		for _, f := range r.Formats {
			br.formats[f] = true
		}
		missing := false
		br.contains = placeholder.ReplaceAllStringFunc(r.Contains, func(m string) string {
			v := strings.TrimSpace(params[m[1:len(m)-1]])
			if v == "" {
				missing = true
			}
			return v
		})
		if missing {
			br.contains = ""
		}
		br.contains = strings.ToLower(br.contains)
		m.rules = append(m.rules, br)
	}
	return m, nil
}

// Matcher decides which findings a bound scenario affects.
type Matcher struct {
	s     Scenario
	rules []boundRule
}

type boundRule struct {
	r        Rule
	names    []string
	kinds    map[string]bool
	formats  map[string]bool
	contains string
}

var nonAlnum = regexp.MustCompile(`[^A-Z0-9]`)

func norm(s string) string { return nonAlnum.ReplaceAllString(strings.ToUpper(s), "") }

// Affected returns the algorithms of f the scenario retires (empty when a
// rule matched the finding as a whole, by format or text), and whether it
// is affected at all.
func (m *Matcher) Affected(f scan.Finding) ([]algo.Info, bool) {
	var hit []algo.Info
	any := false
	for _, r := range m.rules {
		if len(r.formats) > 0 && !r.formats[f.Format] {
			continue
		}
		if r.contains != "" && !containsText(f, r.contains) {
			continue
		}
		byAlgo := len(r.names) > 0 || len(r.kinds) > 0 || r.r.QuantumVulnerable != nil
		if !byAlgo {
			any = true
			continue
		}
		for _, a := range f.Algorithms {
			if r.algoMatches(a) {
				hit = append(hit, a)
				any = true
			}
		}
	}
	return dedupe(hit), any
}

func (r boundRule) algoMatches(a algo.Info) bool {
	if r.r.QuantumVulnerable != nil && a.QuantumVulnerable != *r.r.QuantumVulnerable {
		return false
	}
	if len(r.kinds) > 0 && !r.kinds[string(a.Kind)] {
		return false
	}
	if len(r.names) > 0 {
		n := norm(a.Name)
		for _, want := range r.names {
			if strings.Contains(n, want) {
				return true
			}
		}
		return false
	}
	return true
}

func containsText(f scan.Finding, want string) bool {
	if strings.Contains(strings.ToLower(f.Location), want) || strings.Contains(strings.ToLower(f.Detail), want) {
		return true
	}
	for _, v := range f.Labels {
		if strings.Contains(strings.ToLower(v), want) {
			return true
		}
	}
	return false
}

func dedupe(in []algo.Info) []algo.Info {
	seen := map[string]bool{}
	var out []algo.Info
	for _, a := range in {
		if !seen[a.Name] {
			seen[a.Name] = true
			out = append(out, a)
		}
	}
	return out
}

// Deadline returns the earliest deadline among the kinds of the retired
// algorithms, or "".
func (m *Matcher) Deadline(retired []algo.Info) string {
	best := ""
	for _, a := range retired {
		if d := m.s.Deadlines[string(a.Kind)]; d != "" && (best == "" || d < best) {
			best = d
		}
	}
	if best == "" && len(retired) == 0 {
		for _, d := range m.s.Deadlines {
			if best == "" || d < best {
				best = d
			}
		}
	}
	return best
}

// Scenario returns the scenario this matcher was bound from.
func (m *Matcher) Scenario() Scenario { return m.s }
