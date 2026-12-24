// Package policy defines named encryption policies. Applications ask for a
// policy ("pq-hybrid-25y"), never for an algorithm, so the algorithm can be
// changed centrally and existing data upgraded with a rewrap.
package policy

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/kem"
	"github.com/miteshpant/rewrap/pkg/rwp"
)

// Target formats a policy can require.
const (
	FormatRWP     = "rwp"     // Rewrap's own format (default)
	FormatOpenPGP = "openpgp" // OpenPGP messages (RFC 9580 + post-quantum keys)
	FormatAge     = "age"     // age files (age-encryption.org/v1)
	FormatCMS     = "cms"     // CMS / S/MIME enveloped data (RFC 5652, ML-KEM recipients per RFC 9629)
	FormatZip     = "zip"     // password-protected ZIP archives (WinZip AES-256)
)

// OpenPGP key algorithms a policy can require (post-quantum OpenPGP).
var openpgpKEMs = map[string]bool{"ML-KEM-768+X25519": true, "ML-KEM-1024+X448": true}

// Policy describes how data under this policy must be protected.
type Policy struct {
	Name         string `json:"name"`
	Description  string `json:"description,omitempty"`
	Format       string `json:"format,omitempty"`        // rwp (default) or openpgp
	KEM          string `json:"kem"`                     // required recipient type, e.g. X25519MLKEM768, kms:aws, or ML-KEM-768+X25519 (openpgp)
	SecrecyYears int    `json:"secrecy_years,omitempty"` // how long the data must stay confidential
	Deprecated   bool   `json:"deprecated,omitempty"`    // data under this policy should be migrated
}

// EffectiveFormat returns the policy's format, defaulting to RWP.
func (p Policy) EffectiveFormat() string {
	if p.Format == "" {
		return FormatRWP
	}
	return p.Format
}

// QuantumSafeKMS lists KMS recipient types that wrap data keys with a
// symmetric key held in the KMS (AES-256), which quantum computers do not
// break. Anything else, including kms:azure-rsa (RSA-OAEP) and unknown types,
// is not treated as post-quantum.
var QuantumSafeKMS = algo.SymmetricKMS

// VaultRSA is the algorithm name given to a kms:vault recipient whose data key
// was wrapped by an RSA Transit key.
const VaultRSA = "kms:vault-rsa"

// RecipientAlgorithm names what protects r's data key: r.Type, except for a
// Vault Transit recipient. Transit writes "vault:vN:<base64>" for symmetric
// and RSA keys alike; a 32-byte data key wrapped by AES-GCM or
// ChaCha20-Poly1305 decodes to 60 bytes, by RSA-OAEP to 256 or more, so a
// large one is reported as VaultRSA (quantum-vulnerable).
func RecipientAlgorithm(r rwp.Recipient) string {
	if r.Type == "kms:vault" && VaultWrapIsRSA(r.Wrapped) {
		return VaultRSA
	}
	return r.Type
}

// RecipientPostQuantum reports whether r's data key is protected against
// quantum attacks: a post-quantum or hybrid KEM, or a KMS that wraps with a
// symmetric key.
func RecipientPostQuantum(r rwp.Recipient) bool {
	a := RecipientAlgorithm(r)
	if strings.HasPrefix(a, "kms:") {
		return QuantumSafeKMS[a]
	}
	sc, err := kem.Lookup(a)
	return err == nil && sc.PostQuantum()
}

// HeaderPostQuantum reports whether every recipient of h is post-quantum
// (see RecipientPostQuantum). A header with no recipients is not.
func HeaderPostQuantum(h *rwp.Header) bool {
	if h == nil || len(h.Recipients) == 0 {
		return false
	}
	for _, r := range h.Recipients {
		if !RecipientPostQuantum(r) {
			return false
		}
	}
	return true
}

// VaultWrapIsRSA reports whether a Vault Transit ciphertext has the size of
// an RSA ciphertext rather than an AEAD-wrapped 32-byte key.
func VaultWrapIsRSA(ct []byte) bool {
	parts := strings.SplitN(string(ct), ":", 3)
	if len(parts) != 3 || parts[0] != "vault" {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(parts[2])
	return err == nil && len(raw) >= 128
}

// PostQuantum reports whether data migrated to this policy is protected
// against quantum attacks: post-quantum or hybrid recipients, or wrapping by a
// KMS (a symmetric key held in the KMS). Deprecated policies are never
// post-quantum targets.
func (p Policy) PostQuantum() bool {
	if p.Deprecated {
		return false
	}
	switch p.EffectiveFormat() {
	case FormatOpenPGP, FormatAge, FormatCMS:
		return true // validate() accepts only post-quantum KEMs for these formats
	case FormatZip:
		return true // password-based AES-256: no public-key cryptography to break
	}
	if strings.HasPrefix(p.KEM, "kms:") {
		return QuantumSafeKMS[p.KEM]
	}
	sc, err := kem.Lookup(p.KEM)
	return err == nil && sc.PostQuantum()
}

func (p Policy) validate() error {
	switch p.EffectiveFormat() {
	case FormatRWP:
		if !KnownWrapType(p.KEM) {
			return fmt.Errorf("policy %q: unknown kem %q", p.Name, p.KEM)
		}
	case FormatOpenPGP:
		if !openpgpKEMs[p.KEM] {
			return fmt.Errorf("policy %q: OpenPGP policies need kem ML-KEM-768+X25519 or ML-KEM-1024+X448, got %q", p.Name, p.KEM)
		}
	case FormatAge:
		if p.KEM != "mlkem768x25519" {
			return fmt.Errorf("policy %q: age policies need kem mlkem768x25519 (post-quantum hybrid recipients), got %q", p.Name, p.KEM)
		}
	case FormatCMS:
		if p.KEM != "ML-KEM-768" && p.KEM != "ML-KEM-1024" {
			return fmt.Errorf("policy %q: CMS policies need kem ML-KEM-768 or ML-KEM-1024, got %q", p.Name, p.KEM)
		}
	case FormatZip:
		if p.KEM != "aes-256" {
			return fmt.Errorf("policy %q: ZIP policies need kem aes-256 (WinZip AES-256 under the archive's password), got %q", p.Name, p.KEM)
		}
	default:
		return fmt.Errorf("policy %q: unknown format %q (rwp, openpgp, age, cms, zip)", p.Name, p.Format)
	}
	return nil
}

// Set is a collection of policies with a default.
type Set struct {
	Default  string   `json:"default,omitempty"`
	Policies []Policy `json:"policies"`
}

// Builtin returns the policies every installation has.
func Builtin() *Set {
	return &Set{
		Default: "pq-hybrid",
		Policies: []Policy{
			{Name: "pq-hybrid", KEM: kem.NameHybrid, SecrecyYears: 10,
				Description: "Hybrid X25519 + ML-KEM-768 key wrapping, AES-256-GCM payload. Default."},
			{Name: "pq-hybrid-25y", KEM: kem.NameHybrid, SecrecyYears: 25,
				Description: "As pq-hybrid, for data that must stay confidential for 25+ years (health, legal, national security)."},
			{Name: "pq-fips", KEM: kem.NameP256Hybrid, SecrecyYears: 10,
				Description: "Hybrid ECDH P-256 + ML-KEM-768: every algorithm is FIPS-approved, but the hybrid combiner is Rewrap's own, not an SP 800-56C KDF (see docs/fips.md)."},
			{Name: "cnsa2", KEM: kem.NameMLKEM1024, SecrecyYears: 25,
				Description: "ML-KEM-1024 and AES-256, the CNSA 2.0 key establishment and cipher. Not full CNSA 2.0: RWP v1 hashes with SHA-256 and SHA3-256, not SHA-384/512 (see docs/fips.md)."},
			{Name: "openpgp-pq", Format: FormatOpenPGP, KEM: "ML-KEM-768+X25519", SecrecyYears: 10,
				Description: "Keep OpenPGP, upgrade the keys: messages encrypted to post-quantum OpenPGP keys (ML-KEM-768 + X25519)."},
			{Name: "age-pq", Format: FormatAge, KEM: "mlkem768x25519", SecrecyYears: 10,
				Description: "Keep age, upgrade the recipients: files encrypted to post-quantum hybrid (age1pq1) recipients."},
			{Name: "cms-pq", Format: FormatCMS, KEM: "ML-KEM-768", SecrecyYears: 10,
				Description: "Keep CMS / S/MIME, upgrade the recipients: messages re-encrypted to ML-KEM-768 recipients (RFC 9629), AES-256-GCM. Opens in OpenSSL 3.6+."},
			{Name: "zip-aes256", Format: FormatZip, KEM: "aes-256", SecrecyYears: 10,
				Description: "Keep ZIP, replace broken ZipCrypto (and AES-128) with WinZip AES-256 under the archive's password. Opens in 7-Zip and WinZip; the ZIP support built into Windows Explorer and macOS Finder does not read AES."},
			{Name: "legacy-x25519", KEM: kem.NameX25519, SecrecyYears: 1, Deprecated: true,
				Description: "Classical X25519 only. Quantum-vulnerable: kept so legacy data can be represented and upgraded."},
		},
	}
}

// KnownWrapType reports whether t is a recipient type Rewrap can produce.
func KnownWrapType(t string) bool {
	if _, err := kem.Lookup(t); err == nil {
		return true
	}
	return strings.HasPrefix(t, "kms:")
}

// Load reads a JSON policy file and merges it over the built-in policies.
func Load(path string) (*Set, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s, err := Parse(b)
	if err != nil {
		return nil, fmt.Errorf("policy: %s: %w", path, err)
	}
	return s, nil
}

// Parse reads JSON policies and merges them over the built-in policies.
func Parse(b []byte) (*Set, error) {
	var f Set
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	s := Builtin()
	for _, p := range f.Policies {
		if p.Name == "" {
			return nil, fmt.Errorf("policy without a name")
		}
		if b, builtin := Builtin().Get(p.Name); builtin && b != p {
			// Redefining a built-in name would let a policy file (or a
			// compromised server) turn "pq-hybrid" into something weaker.
			return nil, fmt.Errorf("policy %q is built-in and cannot be redefined; give your policy a new name", p.Name)
		} else if builtin {
			continue // an identical copy, as servers send the full set
		}
		if err := p.validate(); err != nil {
			return nil, err
		}
		s.put(p)
	}
	if f.Default != "" {
		if _, ok := s.Get(f.Default); !ok {
			return nil, fmt.Errorf("default %q is not defined", f.Default)
		}
		s.Default = f.Default
	}
	return s, nil
}

func (s *Set) put(p Policy) {
	for i := range s.Policies {
		if s.Policies[i].Name == p.Name {
			s.Policies[i] = p
			return
		}
	}
	s.Policies = append(s.Policies, p)
}

// Get returns the named policy.
func (s *Set) Get(name string) (Policy, bool) {
	for _, p := range s.Policies {
		if p.Name == name {
			return p, true
		}
	}
	return Policy{}, false
}

// Names returns policy names in sorted order.
func (s *Set) Names() []string {
	var n []string
	for _, p := range s.Policies {
		n = append(n, p.Name)
	}
	sort.Strings(n)
	return n
}

// Compliant reports whether an RWP header satisfies the target policy: the
// header must be labelled with the target policy and every recipient must
// use the policy's KEM (one weak recipient weakens the whole file).
func (s *Set) Compliant(h *rwp.Header, target string) (bool, string) {
	p, ok := s.Get(target)
	if !ok {
		return false, fmt.Sprintf("unknown policy %q", target)
	}
	if p.EffectiveFormat() != FormatRWP {
		return false, fmt.Sprintf("policy %q requires %s format, not RWP", p.Name, p.EffectiveFormat())
	}
	if h.Policy != p.Name {
		return false, fmt.Sprintf("labelled %q, want %q", h.Policy, p.Name)
	}
	for _, r := range h.Recipients {
		if a := RecipientAlgorithm(r); a != p.KEM {
			return false, fmt.Sprintf("recipient %s uses %s, policy requires %s", r.KID, a, p.KEM)
		}
	}
	return true, ""
}
