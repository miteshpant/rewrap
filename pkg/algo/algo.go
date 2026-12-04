// Package algo classifies cryptographic algorithms by how much risk they
// carry today and against a future quantum computer.
//
// The rules are deliberately conservative and explainable: every risky
// classification carries a one-line piece of advice that ends up in reports.
package algo

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Risk is an ordered risk level.
type Risk int

const (
	RiskNone Risk = iota
	RiskLow
	RiskMedium
	RiskHigh
	RiskCritical
)

var riskNames = []string{"none", "low", "medium", "high", "critical"}

func (r Risk) String() string {
	if r < 0 || int(r) >= len(riskNames) {
		return fmt.Sprintf("risk(%d)", int(r))
	}
	return riskNames[r]
}

// MarshalText makes Risk serialize as its name in JSON.
func (r Risk) MarshalText() ([]byte, error) { return []byte(r.String()), nil }

// UnmarshalText parses a risk name.
func (r *Risk) UnmarshalText(b []byte) error {
	v, err := ParseRisk(string(b))
	if err != nil {
		return err
	}
	*r = v
	return nil
}

// ParseRisk parses a risk name such as "high".
func ParseRisk(s string) (Risk, error) {
	for i, n := range riskNames {
		if strings.EqualFold(s, n) {
			return Risk(i), nil
		}
	}
	return RiskNone, fmt.Errorf("unknown risk level %q", s)
}

// Kind is the family an algorithm belongs to.
type Kind string

const (
	Asymmetric Kind = "asymmetric" // key exchange / key transport / public-key encryption
	Signature  Kind = "signature"
	Symmetric  Kind = "symmetric"
	Hash       Kind = "hash"
	Protocol   Kind = "protocol"
	Unknown    Kind = "unknown"
)

// Info is the classification of one algorithm.
type Info struct {
	Name              string `json:"name"`
	Kind              Kind   `json:"kind"`
	QuantumVulnerable bool   `json:"quantum_vulnerable"`
	Risk              Risk   `json:"risk"`
	Advice            string `json:"advice,omitempty"`
}

// RiskFor returns the risk of using the algorithm to protect data that must
// remain confidential (or a signature that must remain trustworthy) for the
// given number of years. Long-lived secrets under a quantum-vulnerable
// algorithm are "harvest now, decrypt later" targets and become critical.
func (i Info) RiskFor(secrecyYears int) Risk {
	// Signatures protect integrity, not confidentiality: recorded data does
	// not become readable when a signature scheme breaks.
	if i.QuantumVulnerable && i.Kind != Signature && secrecyYears >= 10 && i.Risk < RiskCritical {
		return RiskCritical
	}
	return i.Risk
}

const (
	adviceQuantumKEM = "Quantum-vulnerable key exchange/encryption: re-wrap with hybrid X25519+ML-KEM-768."
	adviceQuantumSig = "Quantum-vulnerable signature: add a hybrid Ed25519+ML-DSA-65 signature."
	adviceSmallRSA   = "RSA below 2048 bits is breakable today: re-wrap immediately."
	adviceDSA        = "DSA is deprecated (FIPS 186-5): replace with ML-DSA or hybrid signatures."
	adviceECB        = "ECB mode leaks patterns in the plaintext: re-encrypt with an AEAD (AES-256-GCM)."
	adviceCBC        = "Unauthenticated mode: re-encrypt with an AEAD (AES-256-GCM) to prevent tampering."
	adviceAES128     = "AES-128 is acceptable today; prefer AES-256 for data that must stay secret for decades."
	adviceBroken     = "Broken or deprecated cipher: re-encrypt with AES-256-GCM."
	adviceWeakHash   = "Collision-broken hash: move to SHA-256 or SHA-3."
	adviceUnknown    = "Unrecognized algorithm: review manually."
	adviceOldTLS     = "SSL 3.0, TLS 1.0 and TLS 1.1 are deprecated (RFC 8996): allow only TLS 1.2 and 1.3."
)

var nonAlnum = regexp.MustCompile(`[^A-Z0-9]`)
var digits = regexp.MustCompile(`\d+`)

// Classify returns the classification of a free-form algorithm name such as
// "RSA-2048", "rsaEncryption", "AES-256-GCM" or "X25519MLKEM768".
func Classify(name string) Info {
	n := nonAlnum.ReplaceAllString(strings.ToUpper(name), "")
	info := Info{Name: name}
	set := func(k Kind, qv bool, r Risk, advice string) Info {
		info.Kind, info.QuantumVulnerable, info.Risk = k, qv, r
		if r > RiskNone {
			info.Advice = advice
		}
		return info
	}
	has := func(subs ...string) bool {
		for _, s := range subs {
			if strings.Contains(n, s) {
				return true
			}
		}
		return false
	}

	// Protocol versions.
	if strings.HasPrefix(n, "SSL") || strings.HasPrefix(n, "TLS1") || strings.HasPrefix(n, "TLSV1") {
		switch v := strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(n, "SSL"), "TLSV"), "TLS"); {
		case strings.HasPrefix(n, "SSL"), v == "10", v == "11", v == "1":
			return set(Protocol, false, RiskCritical, adviceOldTLS)
		case v == "12", v == "13":
			return set(Protocol, false, RiskNone, "")
		}
	}

	// KMS recipients: a symmetric (AES-256) key held by a key management
	// service, unless the type says RSA wrapping is used.
	if strings.HasPrefix(strings.ToLower(name), "kms:") && !has("RSA") {
		return set(Symmetric, false, RiskNone, "")
	}

	// Post-quantum and hybrid schemes first, so "X25519MLKEM768" is not
	// mistaken for plain X25519.
	switch {
	case has("MLKEM", "KYBER", "SNTRUP", "FRODO", "HQC", "MCELIECE"):
		return set(Asymmetric, false, RiskNone, "")
	case has("MLDSA", "DILITHIUM", "SLHDSA", "SPHINCS", "FNDSA", "FALCON", "XMSS", "LMS"):
		return set(Signature, false, RiskNone, "")
	}

	switch {
	case has("RSA"):
		bits := firstNumber(n)
		if bits > 0 && bits < 2048 {
			return set(kindOf(n), true, RiskCritical, adviceSmallRSA)
		}
		k := kindOf(n)
		if k == Signature {
			return set(k, true, RiskHigh, adviceQuantumSig)
		}
		return set(k, true, RiskHigh, adviceQuantumKEM)
	case has("ED25519", "ED448", "ECDSA", "EDDSA"):
		return set(Signature, true, RiskHigh, adviceQuantumSig)
	case n == "DSA" || strings.HasPrefix(n, "DSA"):
		return set(Signature, true, RiskCritical, adviceDSA)
	case has("X25519", "X448", "ECDH", "ECIES", "ELGAMAL", "DIFFIEHELLMAN", "SECP", "BRAINPOOL", "CURVE25519") ||
		n == "DH" || n == "EC" || strings.HasPrefix(n, "P256") || strings.HasPrefix(n, "P384") || strings.HasPrefix(n, "P521"):
		return set(Asymmetric, true, RiskHigh, adviceQuantumKEM)
	}

	switch {
	case has("3DES", "TRIPLEDES", "DESEDE", "TDEA"), n == "DES" || strings.HasPrefix(n, "DESCBC") || strings.HasPrefix(n, "DESECB"),
		has("RC4", "ARCFOUR", "RC2", "ZIPCRYPTO"):
		return set(Symmetric, false, RiskCritical, adviceBroken)
	case has("BLOWFISH", "CAST5", "CAST128", "IDEA"):
		return set(Symmetric, false, RiskHigh, adviceBroken)
	case has("CHACHA20", "XCHACHA"):
		return set(Symmetric, false, RiskNone, "")
	case has("AES", "CAMELLIA", "TWOFISH", "SERPENT"):
		switch {
		case has("ECB"):
			return set(Symmetric, false, RiskHigh, adviceECB)
		case has("CBC", "CFB", "OFB") && !has("HMAC"):
			return set(Symmetric, false, RiskMedium, adviceCBC)
		}
		if bits := firstNumber(n); bits == 128 {
			return set(Symmetric, false, RiskLow, adviceAES128)
		}
		return set(Symmetric, false, RiskNone, "")
	}

	switch {
	case has("MD5", "MD4", "MD2"):
		return set(Hash, false, RiskCritical, adviceWeakHash)
	case n == "SHA1" || n == "SHA" || has("SHA1WITH", "HMACSHA1"):
		return set(Hash, false, RiskHigh, adviceWeakHash)
	case has("SHA2", "SHA3", "SHA384", "SHA512", "BLAKE", "SHAKE"):
		return set(Hash, false, RiskNone, "")
	}

	return set(Unknown, false, RiskMedium, adviceUnknown)
}

func kindOf(n string) Kind {
	if strings.Contains(n, "PSS") || strings.Contains(n, "SIG") || strings.Contains(n, "WITH") || strings.Contains(n, "PKCS1V15SIGN") {
		return Signature
	}
	return Asymmetric
}

func firstNumber(n string) int {
	for _, m := range digits.FindAllString(n, -1) {
		v, err := strconv.Atoi(m)
		if err == nil && v >= 64 {
			return v
		}
	}
	return 0
}
