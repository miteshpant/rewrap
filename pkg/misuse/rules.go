// Package misuse finds cryptographic implementation mistakes in Go source:
// the bugs capable automated analysis will find long before anyone breaks
// the mathematics. It uses the Go syntax tree with simple data-flow within
// each function (where a value comes from, and whether anything fills it in
// before use), and reports only patterns with a measured low false-positive
// rate on its labeled benchmark (see docs/misuse.md).
package misuse

import "github.com/miteshpant/rewrap/pkg/algo"

// Rule describes one misuse class.
type Rule struct {
	ID    string    `json:"id"`
	Title string    `json:"title"`
	Risk  algo.Risk `json:"risk"`
	Why   string    `json:"why"`
	Fix   string    `json:"fix"`
}

// Rules lists every rule.
func Rules() []Rule {
	return []Rule{
		{"go-static-nonce", "AEAD nonce is fixed", algo.RiskCritical,
			"Reusing a nonce with the same key breaks AES-GCM and ChaCha20-Poly1305: it leaks the XOR of plaintexts and lets an attacker forge messages.",
			"Generate a fresh nonce for every message: `nonce := make([]byte, aead.NonceSize()); if _, err := rand.Read(nonce); err != nil { ... }` (crypto/rand), and store it with the ciphertext. For many messages per key, use XChaCha20-Poly1305 or a counter that never repeats."},
		{"go-static-iv", "Cipher IV is fixed", algo.RiskHigh,
			"A fixed IV makes CBC deterministic (equal plaintext prefixes are visible) and makes CTR, OFB and CFB reuse the keystream, which leaks plaintext.",
			"Generate a random IV per message with crypto/rand and send it with the ciphertext. Prefer an AEAD (cipher.NewGCM or chacha20poly1305) over unauthenticated modes."},
		{"go-math-rand-secret", "Secret generated with math/rand", algo.RiskCritical,
			"math/rand is not a cryptographic generator: its output can be predicted, so keys, tokens and codes made with it can be guessed.",
			"Use crypto/rand: `rand.Read(buf)` for bytes, `rand.Int(rand.Reader, max)` for numbers, or `rand.Text()` (Go 1.24+) for tokens."},
		{"go-tls-insecure", "TLS certificate verification disabled", algo.RiskHigh,
			"InsecureSkipVerify accepts any certificate, so anyone on the network path can impersonate the server and read or change the traffic.",
			"Remove InsecureSkipVerify. For private CAs set RootCAs; for pinning use VerifyConnection, which runs in addition to normal verification."},
		{"go-tls-old-version", "TLS 1.0 or 1.1 allowed", algo.RiskHigh,
			"TLS 1.0 and 1.1 are deprecated (RFC 8996) and lack modern protections.",
			"Set MinVersion to tls.VersionTLS12 or later (Go's default)."},
		{"go-hardcoded-key", "Hardcoded or all-zero key", algo.RiskHigh,
			"A key in source code is known to everyone with the code or the binary, and cannot be rotated without a release.",
			"Load keys from a KMS, a secret manager or the environment at runtime, or derive them from a secret with HKDF. Rewrap's SDK takes keys from policies and KMS providers."},
		{"go-weak-kdf", "Weak password-based key derivation", algo.RiskMedium,
			"Too few iterations (or a plain hash) let attackers test billions of password guesses per second on GPUs.",
			"Use Argon2id (at least 19 MiB memory, 2 iterations), scrypt (N ≥ 2^17, r = 8, p = 1) or PBKDF2-HMAC-SHA256 with at least 600,000 iterations (SHA-512: 210,000; SHA-1: 1,300,000)."},
		{"go-static-salt", "Fixed salt in key derivation", algo.RiskMedium,
			"A fixed salt lets one precomputed table attack every password at once.",
			"Generate a random salt of at least 16 bytes per password with crypto/rand and store it with the hash."},
		{"go-ecb-mode", "Block cipher used in ECB mode", algo.RiskHigh,
			"Encrypting block by block with the raw cipher (ECB) reveals patterns: equal plaintext blocks give equal ciphertext blocks.",
			"Use an AEAD: `cipher.NewGCM(block)` with a random nonce, or chacha20poly1305."},
	}
}

// RuleByID returns a rule.
func RuleByID(id string) (Rule, bool) {
	for _, r := range Rules() {
		if r.ID == id {
			return r, true
		}
	}
	return Rule{}, false
}
