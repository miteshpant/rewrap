// Package misuse finds cryptographic implementation mistakes in Go, Python
// and Java source:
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
		{"py-ecb-mode", "Block cipher used in ECB mode (Python)", algo.RiskHigh,
			"ECB encrypts each block on its own, so equal plaintext blocks give equal ciphertext blocks and patterns show through.",
			"Use an AEAD: AESGCM or ChaCha20Poly1305 from cryptography, or AES.new(key, AES.MODE_GCM) with a fresh nonce in PyCryptodome."},
		{"py-static-iv", "Cipher IV or nonce is fixed (Python)", algo.RiskHigh,
			"A fixed IV makes CBC deterministic and makes CTR and GCM reuse the keystream, which leaks plaintext and, for GCM, the authentication key.",
			"Generate a fresh IV or nonce per message with os.urandom (or secrets.token_bytes) and store it with the ciphertext."},
		{"py-hardcoded-key", "Hardcoded key (Python)", algo.RiskHigh,
			"A key in source code is known to everyone with the code and cannot be rotated without a release.",
			"Load the key from a KMS, a secret manager or the environment, or derive it with HKDF from a secret that is."},
		{"py-weak-rsa", "RSA or DSA key below 2048 bits (Python)", algo.RiskHigh,
			"Keys below 2048 bits are within reach of well-funded attackers today, before any quantum computer.",
			"Use at least 3072 bits for RSA, or move to ML-KEM/ML-DSA (with a classical hybrid) where the protocol allows it."},
		{"py-tls-insecure", "TLS certificate verification disabled (Python)", algo.RiskHigh,
			"verify=False, an unverified SSL context or CERT_NONE accepts any certificate, so anyone on the network path can impersonate the server.",
			"Remove it. For a private CA, pass verify='/path/to/ca.pem' or load the CA into the SSL context."},
		{"py-weak-kdf", "Weak password-based key derivation (Python)", algo.RiskMedium,
			"Too few PBKDF2 iterations let attackers test billions of password guesses per second on GPUs.",
			"Use Argon2id (argon2-cffi) or scrypt, or PBKDF2-HMAC-SHA256 with at least 600,000 iterations (SHA-512: 210,000)."},
		{"py-insecure-random", "Secret made with the random module (Python)", algo.RiskCritical,
			"The random module is a Mersenne Twister: its output can be predicted after observing some of it, so keys, tokens and codes made with it can be guessed.",
			"Use the secrets module: secrets.token_bytes, secrets.token_urlsafe, secrets.choice."},
		{"java-ecb-mode", "Block cipher used in ECB mode (Java)", algo.RiskHigh,
			"Cipher.getInstance(\"AES\") defaults to AES/ECB/PKCS5Padding: equal plaintext blocks give equal ciphertext blocks.",
			"Use \"AES/GCM/NoPadding\" with a fresh 12-byte nonce per message and a GCMParameterSpec."},
		{"java-static-iv", "Cipher IV or nonce is fixed (Java)", algo.RiskHigh,
			"A fixed IV makes CBC deterministic and makes CTR and GCM reuse the keystream, which leaks plaintext.",
			"Fill the IV with SecureRandom.nextBytes for every message and send it with the ciphertext."},
		{"java-hardcoded-key", "Hardcoded key (Java)", algo.RiskHigh,
			"A key in source code is in every copy of the jar and cannot be rotated without a release.",
			"Load the key from a KMS, a keystore protected by a secret manager, or the environment."},
		{"java-weak-rsa", "RSA, DSA or DH key below 2048 bits (Java)", algo.RiskHigh,
			"Keys below 2048 bits are within reach of well-funded attackers today.",
			"Initialize the generator with at least 3072, or move to ML-KEM/ML-DSA (JDK 24+, or Bouncy Castle) with a classical hybrid."},
		{"java-insecure-random", "Secret made with java.util.Random (Java)", algo.RiskCritical,
			"java.util.Random, Math.random and ThreadLocalRandom are predictable from a few outputs.",
			"Use java.security.SecureRandom (SecureRandom.getInstanceStrong() for long-term keys)."},
		{"java-tls-trust-all", "Trust-all TLS manager or host name verifier (Java)", algo.RiskHigh,
			"A TrustManager that accepts every certificate, or a HostnameVerifier that returns true, lets anyone on the path impersonate the server.",
			"Remove it. For a private CA, build an SSLContext from a KeyStore holding that CA; keep the default host name verification."},
		{"java-weak-kdf", "Weak password-based key derivation (Java)", algo.RiskMedium,
			"Too few PBKDF2 iterations let attackers test billions of password guesses per second.",
			"Use PBKDF2WithHmacSHA256 with at least 600,000 iterations (SHA-512: 210,000), or Argon2id (Bouncy Castle)."},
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
