// SPDX-License-Identifier: FSL-1.1-ALv2

// Package fix changes files to remove a finding: deterministic rules first
// (this file), and for what rules cannot do, a model under the AI migration
// agent's checks (docs/migration-agent.md). Every change is a proposal: the
// agent opens a pull request and a person merges it.
package fix

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

// Edit is a change to one file.
type Edit struct {
	Path    string `json:"path"`
	Before  []byte `json:"-"`
	After   []byte `json:"-"`
	Rule    string `json:"rule"`
	Summary string `json:"summary"`
}

// ErrNoRule means no rule covers the file: a model, or a person, is needed.
var ErrNoRule = errors.New("no rule for this finding")

// replacement is a byte range of the file and what replaces it.
type replacement struct {
	start, end int
	with       string
}

func apply(src string, reps []replacement) string {
	sort.Slice(reps, func(i, j int) bool { return reps[i].start > reps[j].start })
	for _, r := range reps {
		src = src[:r.start] + r.with + src[r.end:]
	}
	return src
}

// pqName is how each platform spells the hybrid group it should prefer.
var pqName = map[string]string{
	"nginx": "X25519MLKEM768", "ingress-nginx": "X25519MLKEM768", "apache": "X25519MLKEM768",
	"haproxy": "X25519MLKEM768", "envoy": "X25519MLKEM768", "caddy": "x25519mlkem768",
	"openssh": "mlkem768x25519-sha256", "openssl": "X25519MLKEM768",
}

// separator returns the separator a list uses, defaulting per platform.
func separator(platform, value string) string {
	switch platform {
	case "openssh":
		return ","
	case "caddy":
		return " "
	case "envoy":
		return ", "
	}
	if strings.Contains(value, ",") && !strings.Contains(value, ":") {
		return ","
	}
	return ":"
}

// Rules fixes a file by rule, or returns ErrNoRule. The result is checked:
// the file must no longer have the finding.
func Rules(path string, data []byte) (*Edit, error) {
	src := string(data)
	var reps []replacement
	var notes []string
	rule := ""

	for _, s := range scan.KexSettings(path, data) {
		pq := pqName[s.Platform]
		switch {
		case s.Removes && s.PostQuantum:
			// OpenSSH "-": stop taking the post-quantum methods out.
			var keep []string
			for _, g := range s.Groups {
				if !scan.IsPostQuantumGroup(g) {
					keep = append(keep, g)
				}
			}
			if len(keep) == 0 {
				ls, le := lineBounds(src, s.Start)
				reps = append(reps, replacement{ls, le, ""})
			} else {
				reps = append(reps, replacement{s.Start, s.End, "-" + strings.Join(keep, ",")})
			}
			notes = append(notes, fmt.Sprintf("line %d: KexAlgorithms no longer removes the post-quantum methods", s.Line))
		case s.Removes || s.PostQuantum, len(s.Groups) == 1 && strings.EqualFold(s.Groups[0], "auto"):
			continue
		case s.ItemAt >= 0: // a YAML list: a new first item
			reps = append(reps, replacement{s.ItemAt, s.ItemAt, s.ItemIndent + "- " + pq + "\n"})
			notes = append(notes, fmt.Sprintf("line %d: %s added first", s.Line, pq))
		default:
			value := src[s.Start:s.End]
			at := s.Start + quotedList(value)
			reps = append(reps, replacement{at, at, pq + separator(s.Platform, value)})
			notes = append(notes, fmt.Sprintf("line %d: %s added first, %s kept as the fallback", s.Line, pq, strings.Join(s.Groups, ", ")))
		}
		rule = "kex-config:" + s.Platform
	}

	pins := scan.OldVersions(path, data)
	for _, p := range pins {
		if p.NoRule {
			// A range or an upper bound: changing part of it would be a
			// guess. The whole file is left to a person or the model.
			return nil, ErrNoRule
		}
	}
	for _, p := range pins {
		rule = "version:" + p.What
		if p.What == "go" {
			reps = append(reps, replacement{p.Start, p.End, p.Want})
			notes = append(notes, fmt.Sprintf("line %d: go %s raised to %s", p.Line, p.Version, p.Want))
			continue
		}
		reps = append(reps, replacement{p.Start, p.End, p.Want})
		notes = append(notes, fmt.Sprintf("line %d: %s %s raised to %s", p.Line, p.What, p.Version, p.Want))
	}
	if strings.EqualFold(filepath.Base(path), "go.mod") {
		reps = append(reps, toolchainBelow(src)...)
	}
	// Bouncy Castle's -jdk15on artifacts stop at 1.70: 1.79 is published as
	// -jdk18on only.
	if len(reps) > 0 && strings.Contains(rule, "bc") {
		for _, m := range reJdk15.FindAllStringIndex(src, -1) {
			reps = append(reps, replacement{m[0], m[1], strings.Replace(src[m[0]:m[1]], "jdk15on", "jdk18on", 1)})
		}
		if reJdk15.MatchString(src) {
			notes = append(notes, "-jdk15on artifacts renamed -jdk18on (1.79 is published only for JDK 8 and later as -jdk18on)")
		}
	}

	if strings.HasSuffix(path, ".go") {
		r, n := goCurvePreferences(src)
		if len(r) > 0 {
			reps, notes, rule = append(reps, r...), append(notes, n...), "go-curve-preferences"
		}
	}

	if len(reps) == 0 {
		return nil, ErrNoRule
	}
	after := apply(src, reps)
	e := &Edit{Path: path, Before: data, After: []byte(after), Rule: rule, Summary: strings.Join(notes, "; ")}
	// A setting that now offers post-quantum key exchange is still reported,
	// at risk none (TR-8): only a finding still at risk means the rule failed.
	if f := scan.Detect(path, e.After, scan.Options{}); f != nil && f.Risk > algo.RiskNone && (f.Format == scan.FormatTLSConfig || f.Format == scan.FormatSSHConfig || f.Format == scan.FormatManifest ||
		strings.Contains(f.Detail, "CurvePreferences")) {
		return nil, fmt.Errorf("rule %s left the finding in place: %s", rule, f.Detail)
	}
	return e, nil
}

var reJdk15 = regexp.MustCompile(`bc(?:prov|pkix|util|tls)-jdk15on`)

// toolchainBelow raises a go.mod toolchain line older than Go 1.24 (it
// would otherwise sit below the go directive).
func toolchainBelow(src string) []replacement {
	m := regexp.MustCompile(`(?m)^toolchain[ \t]+go(\d+\.\d+(?:\.\d+)?)`).FindStringSubmatchIndex(src)
	if m == nil {
		return nil
	}
	var major, minor int
	fmt.Sscanf(src[m[2]:m[3]], "%d.%d", &major, &minor)
	if major > 1 || (major == 1 && minor >= 24) {
		return nil
	}
	return []replacement{{m[2], m[3], "1.24.0"}}
}

var reCurvePrefs = regexp.MustCompile(`CurvePreferences\s*(?::|=)\s*\[\]tls\.CurveID\{([^}]*)\}`)

// goCurvePreferences puts tls.X25519MLKEM768 first in an explicit
// tls.Config CurvePreferences (Go 1.24 and later; go.mod must allow it).
func goCurvePreferences(src string) ([]replacement, []string) {
	var reps []replacement
	var notes []string
	for _, m := range reCurvePrefs.FindAllStringSubmatchIndex(src, -1) {
		list := src[m[2]:m[3]]
		if strings.Contains(list, "X25519MLKEM768") {
			continue
		}
		at := m[2] + (len(list) - len(strings.TrimLeft(list, " \t\n")))
		reps = append(reps, replacement{at, at, "tls.X25519MLKEM768, "})
		notes = append(notes, fmt.Sprintf("line %d: tls.X25519MLKEM768 added first to CurvePreferences (needs Go 1.24 or later)", 1+strings.Count(src[:m[0]], "\n")))
	}
	return reps, notes
}

// quotedList returns where the list starts inside a value that is one
// quoted string ("X25519:prime256v1"), so the new group goes inside the
// quotes; 0 otherwise.
func quotedList(value string) int {
	t := strings.TrimSpace(value)
	lead := strings.Index(value, t)
	if len(t) < 2 || (t[0] != '"' && t[0] != '\'') {
		return 0
	}
	if strings.IndexByte(t[1:], t[0]) != len(t)-2 {
		return 0 // separate quoted items (Caddy), or no closing quote
	}
	return lead + 1
}

func lineBounds(src string, at int) (int, int) {
	s := strings.LastIndexByte(src[:at], '\n') + 1
	e := strings.IndexByte(src[at:], '\n')
	if e < 0 {
		return s, len(src)
	}
	return s, at + e + 1
}
