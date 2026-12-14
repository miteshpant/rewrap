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
	// An algorithm not known (an encrypted key hides its own) is not
	// raised either: encrypting a key must not make it rate worse than
	// the key in the clear (QA SCAN-11).
	if i.QuantumVulnerable && i.Kind != Signature && i.Kind != Unknown && secrecyYears >= 10 && i.Risk < RiskCritical {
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

// pqKEM matches post-quantum KEM names; hybridRest lists what may remain
// beside them in a recognised name (the classical half of a hybrid).
var (
	pqKEM      = regexp.MustCompile(`MLKEM\d*|KYBER\d*(DRAFT\d*)?`)
	hybridRest = map[string]bool{"": true, "X25519": true, "X448": true, "SECP256R1": true, "SECP384R1": true, "P256": true, "P384": true,
		"HYBRIDX25519": true, "HYBRID": true}
)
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

	// TLS cipher suites (TLS_<kex>_WITH_<cipher>): the key exchange part
	// decides; the cipher is classified separately.
	if strings.HasPrefix(n, "TLS") && strings.Contains(strings.ToUpper(name), "_WITH_") {
		kex := strings.TrimPrefix(strings.SplitN(strings.ToUpper(name), "_WITH_", 2)[0], "TLS_")
		switch {
		case strings.HasPrefix(kex, "RSA"):
			return set(Asymmetric, true, RiskHigh, "RSA key transport: no forward secrecy, and quantum-vulnerable. Use TLS 1.3 with X25519MLKEM768.")
		case strings.Contains(kex, "DH"):
			return set(Asymmetric, true, RiskHigh, adviceQuantumKEM)
		}
	}

	// KMS recipients: a symmetric (AES-256) key held by a key management
	// service, unless the type says RSA or elliptic-curve wrapping is used.
	if strings.HasPrefix(strings.ToLower(name), "kms:") {
		if has("RSA", "ECDH", "ECC", "EC") {
			return set(Asymmetric, true, RiskHigh, "This KMS wraps keys with quantum-vulnerable public-key cryptography: use a symmetric (AES-256) KMS key.")
		}
		return set(Symmetric, false, RiskNone, "")
	}

	// Post-quantum and hybrid schemes first, so "X25519MLKEM768" is not
	// mistaken for plain X25519. A name that mixes post-quantum and classical
	// parts is a hybrid only in a recognised form; anything else ("RSA-2048
	// with fallback MLKEM") is judged by its classical part.
	if pq := pqKEM.FindString(n); pq != "" && hybridRest[strings.Replace(n, pq, "", 1)] {
		if strings.HasPrefix(pq, "KYBER") || strings.Contains(n, "DRAFT") {
			return set(Asymmetric, false, RiskMedium, "Pre-standard Kyber draft: move to ML-KEM (FIPS 203), for example X25519MLKEM768.")
		}
		return set(Asymmetric, false, RiskNone, "")
	}
	switch {
	case has("SNTRUP", "FRODO", "HQC", "MCELIECE") && !has("RSA", "ECDSA", "ECDH"):
		return set(Asymmetric, false, RiskNone, "")
	case has("MLDSA", "DILITHIUM", "SLHDSA", "SPHINCS", "FNDSA", "FALCON", "XMSS", "LMS") && !has("RSA", "ECDSA"):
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
		// JWE's AES-CBC-HMAC-SHA2 (A128CBC-HS256, A256CBC-HS512) is an
		// authenticated, encrypt-then-MAC construction (RFC 7518 5.2)
		// (QA SCAN-15).
		case has("CBC", "CFB", "OFB", "CTR") && !has("HMAC", "CBCHS"):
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
	// "sha256WithRSAEncryption": a hash followed by WITH names a signature.
	hashWith := regexp.MustCompile(`(SHA\d*|MD5|SHA3\d*)WITH`)
	if strings.Contains(n, "PSS") || strings.Contains(n, "SIG") || hashWith.MatchString(n) || strings.Contains(n, "PKCS1V15SIGN") {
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
