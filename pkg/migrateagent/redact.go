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
	reToken      = regexp.MustCompile(`\b(sk-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|xox[abposr]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*)`)
	reURLCreds   = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^\s/:@'"]+:)([^\s/@'"]+)(@)`)
	// name = "value", name: value, NAME=value where the name says secret.
	reNamed = regexp.MustCompile(`(?i)((?:pass(?:word|wd|phrase)?|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret|auth|credential|pwd)[A-Za-z0-9_.-]*["']?\s*(?::=|=|:)\s*["'\x60]?)([^\s"'\x60,;)}{]{6,})`)
	// A long hex or base64 literal in quotes: a key, IV or token in code.
	reKeyLiteral  = regexp.MustCompile(`(["'\x60])([A-Fa-f0-9]{32,}|[A-Za-z0-9+/_-]{40,}={0,2})(["'\x60])`)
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
	text = reURLCreds.ReplaceAllStringFunc(text, func(m string) string {
		s := reURLCreds.FindStringSubmatch(m)
		return s[1] + r.placeholder(s[2]) + s[3]
	})
	text = reNamed.ReplaceAllStringFunc(text, func(m string) string {
		s := reNamed.FindStringSubmatch(m)
		if reReference.MatchString(s[2]) || strings.HasPrefix(s[2], "REWRAP_REDACTED_") || !looksLiteral(s[2]) {
			return m
		}
		return s[1] + r.placeholder(s[2])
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
