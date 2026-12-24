// SPDX-License-Identifier: FSL-1.1-ALv2

package migrateagent

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/miteshpant/rewrap/pkg/misuse"
)

// The re-scan looks for quantum-vulnerable cryptography. A change can
// also make things worse in other ways the re-scan does not see: switch
// TLS verification off, fix a nonce or IV, use ECB, hard-code a key or use
// a predictable random generator. weakening counts those (Rewrap's misuse
// rules for Go, Python and Java; patterns for JavaScript and TypeScript),
// and refuses a change that adds one.

type weakPattern struct {
	rule string
	re   *regexp.Regexp
}

// pyWeak adds to the misuse rules what they leave out on purpose (they
// report only patterns with a low false-positive rate in a whole
// repository; here only what a change adds counts).
var pyWeak = []weakPattern{
	{"py-tls-insecure", regexp.MustCompile(`_create_unverified_context\b|\bverify\s*=\s*False\b|\bCERT_NONE\b|\bcheck_hostname\s*=\s*False\b`)},
	{"py-static-iv", regexp.MustCompile(`(?i)b["'](?:\\x00|\\0)["']\s*\*\s*\d+|\b(?:bytes|bytearray)\(\s*\d+\s*\)|\b(?:nonce|iv)\s*=\s*b["']`)},
	{"py-ecb-mode", regexp.MustCompile(`\bMODE_ECB\b|\bmodes\.ECB\(`)},
}

var jsWeak = []weakPattern{
	{"js-tls-insecure", regexp.MustCompile(`NODE_TLS_REJECT_UNAUTHORIZED|rejectUnauthorized\s*:\s*(?:false|0)\b|checkServerIdentity\s*:\s*\(\s*\)\s*=>\s*(?:undefined|null|\{\s*\})`)},
	{"js-ecb-mode", regexp.MustCompile(`(?i)["'\x60][a-z0-9-]*-ecb["'\x60]`)},
	{"js-static-iv", regexp.MustCompile(`(?:Buffer\.alloc\(\s*(?:12|16)\s*\)|new Uint8Array\(\s*(?:12|16)\s*\))`)},
	{"js-insecure-random", regexp.MustCompile(`Math\.random\s*\(`)},
}

// A suppression comment must not hide what a change adds.
var reIgnore = regexp.MustCompile(`rewrap:ignore`)

func weaknesses(p string, src []byte) map[string]int {
	src = reIgnore.ReplaceAll(src, []byte("rewrap-ignore"))
	n := map[string]int{}
	var fs []misuse.Finding
	switch language(p) {
	case "go":
		fs, _ = misuse.CheckFile(p, src)
	case "python":
		fs = misuse.CheckPython(p, src)
		for _, w := range pyWeak {
			n["re:"+w.rule] += len(w.re.FindAll(src, -1))
		}
	case "java":
		fs = misuse.CheckJava(p, src)
	case "js", "ts":
		for _, w := range jsWeak {
			n["re:"+w.rule] += len(w.re.FindAll(src, -1))
		}
	}
	for _, f := range fs {
		n[f.Rule]++
	}
	return n
}

// WeakeningProblems says what a change to a source file adds that makes
// it weaker (TLS verification off, a fixed nonce or IV, ECB, a hard-coded
// key, predictable random numbers), or nil. CryptoMigrateBench uses it.
func WeakeningProblems(p string, before, after []byte) error { return noWeakening(p, before, after) }

// noWeakening: the change adds no misuse the original did not have.
func noWeakening(p string, before, after []byte) error {
	b, a := weaknesses(p, before), weaknesses(p, after)
	var added []string
	for rule, c := range a {
		if c > b[rule] {
			rule = strings.TrimPrefix(rule, "re:")
			title := rule
			if r, ok := misuse.RuleByID(rule); ok {
				title = r.Title
			}
			added = append(added, fmt.Sprintf("%s (%s)", title, rule))
		}
	}
	if len(added) == 0 {
		return nil
	}
	sort.Strings(added)
	added = slices.Compact(added)
	return fmt.Errorf("the change makes the code weaker: %s", strings.Join(added, "; "))
}
