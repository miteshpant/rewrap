// SPDX-License-Identifier: FSL-1.1-ALv2

package migrateagent

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Redactor replaces secrets with placeholders before text goes to a
// model, and puts them back in what the model returns. A model never sees
// a private key, token, password or key literal, and cannot change one:
// an answer that drops or alters a placeholder is refused.
type Redactor struct {
	values map[string]string // placeholder → secret
	index  map[string]string // secret → placeholder
}

func NewRedactor() *Redactor {
	return &Redactor{values: map[string]string{}, index: map[string]string{}}
}

var (
	rePEMPrivate = regexp.MustCompile(`(?s)-----BEGIN ([A-Z0-9 ]*PRIVATE KEY|OPENSSH PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----.*?-----END [A-Z0-9 ]*-----`)
	reToken      = regexp.MustCompile(`\b(sk-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|xox[abposr]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*|[sr]k_(?:live|test)_[A-Za-z0-9]{10,}|whsec_[A-Za-z0-9]{16,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|SK[0-9a-fA-F]{32}|xapp-[A-Za-z0-9-]{10,}|npm_[A-Za-z0-9]{30,}|pypi-[A-Za-z0-9_-]{30,}|hf_[A-Za-z0-9]{30,}|dop_v1_[a-f0-9]{40,}|shpat_[a-fA-F0-9]{32}|key-[0-9a-f]{32})`)
	// Webhook URLs carry their secret in the path.
	reWebhook  = regexp.MustCompile(`(hooks\.slack\.com/(?:services|workflows|triggers)/|discord(?:app)?\.com/api/webhooks/|outlook\.office\.com/webhook/|webhook\.office\.com/webhookb2/)([A-Za-z0-9/_@-]{10,})`)
	reURLCreds = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^\s/:@'"]+:)([^\s/@'"]+)(@)`)
	// name = "value", name: value, NAME=value where the name says secret.
	reNamed = regexp.MustCompile(`(?i)((?:pass(?:word|wd|phrase)?|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret|auth|credential|pwd|account[_-]?key|shared[_-]?access[_-]?key|sharedaccesssignature)[A-Za-z0-9_.-]*["']?\s*(?::=|=|:)\s*["'\x60]?)([^\s"'\x60,;)}{]{6,})`)
	// A long hex or base64 literal in quotes: a key, IV or token in code.
	reKeyLiteral = regexp.MustCompile(`(["'\x60])([A-Fa-f0-9]{32,}|[A-Za-z0-9+/_-]{40,}={0,2})(["'\x60])`)
	// A padded base64 literal of 16 bytes or more: a key or IV.
	reB64Literal = regexp.MustCompile(`(["'\x60])([A-Za-z0-9+/]{20,}={1,2})(["'\x60])`)
	// A short password in a connection string or config line:
	// password=pw1, pwd=x (no spaces: a DSN, a URL query, an .env file).
	reShortPass = regexp.MustCompile(`(?i)\b((?:password|passwd|pwd|pass)=)([^\s"'\x60;&,)]{1,5})([\s"'\x60;&,)]|$)`)
	// A short quoted password: password = "pw1".
	reShortQuoted = regexp.MustCompile(`(?i)\b((?:pass(?:word|wd|phrase)?|pwd)[A-Za-z0-9_]*["']?\s*(?::=|=|:)\s*)(["'\x60])([^"'\x60\s]{1,5})(["'\x60])`)
	// A variable whose name ends in "key" (signingKey, aes_key, HMAC_KEY)
	// set to a string: name = "…", name := []byte("…"), name = b"…".
	reKeyNamed = regexp.MustCompile(`(?i)\b([A-Za-z0-9_]*key)(["']?\s*(?::=|=|:)\s*(?:\[\]byte\(|b|bytes\(|Buffer\.from\(|)?)(["'\x60])([^"'\x60\n]{8,})(["'\x60])`)
	// A byte array of 16 or more hex bytes: {0x8f, 0x1a, …} in Go, C,
	// Java ((byte) 0x8f) and C#; or b"\x8f\x1a…" in Python.
	reByteArray  = regexp.MustCompile(`\{(\s*(?:\(byte\)\s*)?0[xX][0-9A-Fa-f]{1,2}\s*,){15,}\s*(?:\(byte\)\s*)?0[xX][0-9A-Fa-f]{1,2}\s*,?\s*\}`)
	reHexEscapes = regexp.MustCompile(`(?:\\x[0-9A-Fa-f]{2}){16,}`)
	// The body of a PEM block without its header: DER base64 starts with
	// MII (a SEQUENCE with a two-byte length).
	reDERBase64   = regexp.MustCompile(`MII[A-Za-z0-9+/]{40,}={0,2}(?:(?:\\n|\r?\n)[ \t]*["'+]*[ \t]*[A-Za-z0-9+/]{16,}={0,2})*`)
	rePlaceholder = regexp.MustCompile(`REWRAP_REDACTED_\d+`)
	reReference   = regexp.MustCompile(`^(\$\{?[A-Za-z_]|env:|os\.Getenv|process\.env|<|\{\{|op://|vault:|\*+$)`)
)

func (r *Redactor) placeholder(secret string) string {
	if p, ok := r.index[secret]; ok {
		return p
	}
	p := fmt.Sprintf("REWRAP_REDACTED_%d", len(r.values)+1)
	r.values[p] = secret
	r.index[secret] = p
	return p
}

// Redact returns text with its secrets replaced.
func (r *Redactor) Redact(text string) string {
	text = rePEMPrivate.ReplaceAllStringFunc(text, r.placeholder)
	text = reToken.ReplaceAllStringFunc(text, r.placeholder)
	text = reWebhook.ReplaceAllStringFunc(text, func(m string) string {
		s := reWebhook.FindStringSubmatch(m)
		return s[1] + r.placeholder(s[2])
	})
	text = reDERBase64.ReplaceAllStringFunc(text, r.placeholder)
	text = reByteArray.ReplaceAllStringFunc(text, func(m string) string {
		return "{" + r.placeholder(m[1:len(m)-1]) + "}"
	})
	text = reHexEscapes.ReplaceAllStringFunc(text, r.placeholder)
	text = reURLCreds.ReplaceAllStringFunc(text, func(m string) string {
		s := reURLCreds.FindStringSubmatch(m)
		return s[1] + r.placeholder(s[2]) + s[3]
	})
	text = reNamed.ReplaceAllStringFunc(text, func(m string) string {
		s := reNamed.FindStringSubmatch(m)
		if reReference.MatchString(s[2]) || strings.HasPrefix(s[2], "REWRAP_REDACTED_") || !looksLiteral(s[2]) || reAlgName.MatchString(s[2]) {
			return m
		}
		return s[1] + r.placeholder(s[2])
	})
	text = reShortPass.ReplaceAllStringFunc(text, func(m string) string {
		s := reShortPass.FindStringSubmatch(m)
		if strings.HasPrefix(s[2], "REWRAP_REDACTED_") || reReference.MatchString(s[2]) {
			return m
		}
		return s[1] + r.placeholder(s[2]) + s[3]
	})
	text = reShortQuoted.ReplaceAllStringFunc(text, func(m string) string {
		s := reShortQuoted.FindStringSubmatch(m)
		if reReference.MatchString(s[3]) || !looksLiteral(s[3]) {
			return m
		}
		return s[1] + s[2] + r.placeholder(s[3]) + s[4]
	})
	text = reKeyNamed.ReplaceAllStringFunc(text, func(m string) string {
		s := reKeyNamed.FindStringSubmatch(m)
		if strings.Contains(s[4], "REWRAP_REDACTED_") || reReference.MatchString(s[4]) || !keyValue(s[4]) {
			return m
		}
		return s[1] + s[2] + s[3] + r.placeholder(s[4]) + s[5]
	})
	text = reB64Literal.ReplaceAllStringFunc(text, func(m string) string {
		s := reB64Literal.FindStringSubmatch(m)
		if strings.HasPrefix(s[2], "REWRAP_REDACTED_") || !mixed(s[2]) {
			return m
		}
		return s[1] + r.placeholder(s[2]) + s[3]
	})
	text = reKeyLiteral.ReplaceAllStringFunc(text, func(m string) string {
		s := reKeyLiteral.FindStringSubmatch(m)
		if strings.HasPrefix(s[2], "REWRAP_REDACTED_") || !mixed(s[2]) {
			return m
		}
		return s[1] + r.placeholder(s[2]) + s[3]
	})
	return text
}

// looksLiteral: a value, not code (a function call, a field, a type).
func looksLiteral(v string) bool {
	if strings.ContainsAny(v, "().[]") && !strings.ContainsAny(v, "/+=") {
		return false
	}
	switch strings.ToLower(v) {
	case "true", "false", "null", "none", "nil", "required", "optional", "string", "password", "secret":
		return false
	}
	return true
}

var (
	// An algorithm or format name: "RSA-OAEP-256", "aes-256-gcm", "P-256".
	reAlgName = regexp.MustCompile(`(?i)^(?:(?:rsa|oaep|pss|pkcs\d*|v\d+|sha\d*|sha3|shake\d*|md5|hmac|hs\d+|rs\d+|es\d+|ps\d+|ec|ecdsa|ecdh|ecdhe|ed25519|ed448|x25519|x448|aes\d*|des|3des|gcm|cbc|ctr|ecb|ccm|siv|kw|chacha20|poly1305|ml|kem|dsa|slh|mlkem\d*|mldsa\d*|kyber\d*|dilithium\d*|secp\d+[rk]\d|prime\d+v\d|p|curve25519|nist|der|pem|jwk|raw|pkix|spki|spk|x509|base64|hex|utf-?8|\d+)[-_ /]?)+$`)
	// A file path, a URL, an environment variable name, or an identifier.
	reNotKeyValue = regexp.MustCompile(`^(?:[./~]|[A-Za-z]:\\|[a-z]+://)|\.(?:pem|key|crt|cer|der|p12|pfx|jks|json|ya?ml|txt|pub)$|^[A-Z][A-Z0-9_]*$|^[a-z]+(?:[A-Z][a-z0-9]*)+$`)
)

// keyValue: the value of a variable named *key is the key itself, not
// an algorithm name, a path, a URL, an environment variable name, a
// camelCase identifier. A passphrase with spaces is still redacted.
func keyValue(v string) bool {
	return !reAlgName.MatchString(v) && !reNotKeyValue.MatchString(v)
}

// mixed: a long literal with digits and letters (not a sentence or a
// package path).
func mixed(v string) bool {
	return strings.ContainsAny(v, "0123456789") && strings.ContainsAny(v, "abcdefABCDEFghijklmnopqrstuvwxyzGHIJKLMNOPQRSTUVWXYZ") && !strings.Contains(v, " ")
}

// Count is how many secrets were replaced.
func (r *Redactor) Count() int { return len(r.values) }

// Restore puts the secrets back. Every placeholder the model was shown in
// original must come back unchanged, and none may be invented.
func (r *Redactor) Restore(redactedOriginal, answer string) (string, error) {
	for p := range r.values {
		if strings.Count(redactedOriginal, p) != strings.Count(answer, p) {
			return "", fmt.Errorf("the answer changed a redacted value (%s): a person has to make this change", p)
		}
	}
	for _, m := range rePlaceholder.FindAllString(answer, -1) {
		if _, ok := r.values[m]; !ok {
			return "", fmt.Errorf("the answer has an unknown placeholder %s", m)
		}
	}
	// Longest placeholder first, so _1 does not match inside _12.
	keys := make([]string, 0, len(r.values))
	for p := range r.values {
		keys = append(keys, p)
	}
	sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })
	for _, p := range keys {
		answer = strings.ReplaceAll(answer, p, r.values[p])
	}
	return answer, nil
}
