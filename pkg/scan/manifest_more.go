// SPDX-License-Identifier: FSL-1.1-ALv2

package scan

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/miteshpant/rewrap/pkg/algo"
)

// Checked against the registries (December 2026):
//   - pyca/cryptography ships cryptography.hazmat.primitives.asymmetric.mlkem
//     and mldsa from 47.0.0 (not in 46.0.x wheels).
//   - Node.js bundles OpenSSL 3.5, whose default TLS groups put
//     X25519MLKEM768 first, from 22.20.0 and 24.5.0 (nodejs.org/dist/
//     index.json); 23.x never did. crypto.encapsulate() (ML-KEM) arrives
//     in 24.7.0.
const (
	minPyCryptography = "47.0.0"
	minNode22         = "22.20.0"
	minNode24         = "24.5.0"
)

func isPythonManifest(base string) bool {
	return base == "pyproject.toml" || base == "pipfile" ||
		((strings.HasPrefix(base, "requirements") || strings.HasPrefix(base, "constraints")) && (strings.HasSuffix(base, ".txt") || strings.HasSuffix(base, ".in")))
}

func isNodeManifest(base string) bool {
	return base == "package.json" || base == ".nvmrc" || base == ".node-version"
}

var (
	// requirements.txt: cryptography[ssh]>=42,<47 ; python_version>"3.9"
	rePyReqLine = regexp.MustCompile(`(?im)^[ \t]*cryptography(?:[ \t]*\[[^\]\n]*\])?([ \t]*[=~<>!^][^;#\n]*)?[ \t]*(?:[;#].*)?$`)
	// pyproject (PEP 621) or Pipfile/Poetry strings.
	rePyPEP508 = regexp.MustCompile(`["']cryptography(?:[ \t]*\[[^\]\n]*\])?([ \t]*[=~<>!^][^"';\n]*)?[ \t]*["';]`)
	rePyPoetry = regexp.MustCompile(`(?m)^[ \t]*cryptography[ \t]*=[ \t]*(?:\{[^}\n]*?version[ \t]*=[ \t]*)?["']([^"'\n]*)["']`)
	rePySpec   = regexp.MustCompile(`(===|==|~=|<=|>=|!=|<|>|\^|~)?[ \t]*v?([0-9]+(?:\.[0-9]+)*)`)
)

// pythonPins finds cryptography requirements that exclude 47.0.0 and
// everything after it.
func pythonPins(base, src string) []VersionPin {
	type span struct{ s, e int }
	var specs []span
	if strings.HasSuffix(base, ".txt") || strings.HasSuffix(base, ".in") {
		for _, m := range rePyReqLine.FindAllStringSubmatchIndex(src, -1) {
			if m[2] >= 0 {
				specs = append(specs, span{m[2], m[3]})
			}
		}
	} else {
		for _, m := range rePyPEP508.FindAllStringSubmatchIndex(src, -1) {
			if m[2] >= 0 {
				specs = append(specs, span{m[2], m[3]})
			}
		}
		for _, m := range rePyPoetry.FindAllStringSubmatchIndex(src, -1) {
			specs = append(specs, span{m[2], m[3]})
		}
	}
	var out []VersionPin
	for _, sp := range specs {
		text := src[sp.s:sp.e]
		parts := rePySpec.FindAllStringSubmatchIndex(text, -1)
		for _, p := range parts {
			op, ver := "", text[p[4]:p[5]]
			if p[2] >= 0 {
				op = text[p[2]:p[3]]
			}
			blocked := false
			switch op {
			case "==", "===", "~=", "^", "~", "<=", "":
				blocked = !atLeastVersion(ver, minPyCryptography)
			case "<":
				blocked = !atLeastVersion(ver, "47.0.1")
			}
			if !blocked {
				continue
			}
			want := "47.0.0"
			if strings.Count(ver, ".") == 1 {
				want = "47.0"
			}
			pin := VersionPin{Line: lineAt(src, sp.s), What: "cryptography", Version: strings.TrimSpace(text[p[0]:p[1]]), Want: want,
				Start: sp.s + p[4], End: sp.s + p[5]}
			// The fixer changes only a single specifier of a simple form;
			// upper bounds and ranges need a person.
			if len(parts) != 1 || op == "<" || op == "<=" || op == "===" {
				pin.NoRule = true
			}
			out = append(out, pin)
			break
		}
	}
	return out
}

var (
	reNodeEngines = regexp.MustCompile(`"engines"[ \t\r\n]*:[ \t\r\n]*\{[^}]*?"node"[ \t\r\n]*:[ \t\r\n]*"([^"]*)"`)
	reNodeVer     = regexp.MustCompile(`^(>=|\^|~|=|v)?[ \t]*v?([0-9]+)(?:\.([0-9]+|x|\*))?(?:\.([0-9]+|x|\*))?$`)
)

// nodeMinimum is the lowest version a range allows.
func nodeMinimum(r string) (maj, min, patch int, ok bool) {
	best := -1
	for _, alt := range strings.Split(r, "||") {
		alt = strings.TrimSpace(alt)
		f := strings.Fields(strings.ReplaceAll(alt, " - ", " "))
		if len(f) == 0 {
			return 0, 0, 0, false
		}
		first := f[0]
		if strings.HasPrefix(first, "<") || first == "*" || first == "x" || first == "latest" {
			return 0, 0, 0, true // no lower bound
		}
		m := regexp.MustCompile(`([0-9]+)(?:\.([0-9]+))?(?:\.([0-9]+))?`).FindStringSubmatch(first)
		if m == nil {
			return 0, 0, 0, false
		}
		a, _ := strconv.Atoi(m[1])
		b, _ := strconv.Atoi(m[2])
		c, _ := strconv.Atoi(m[3])
		if strings.HasPrefix(first, ">") && !strings.HasPrefix(first, ">=") {
			c++ // >X: the next patch
		}
		v := a*1_000_000 + b*1_000 + c
		if best < 0 || v < best {
			best, maj, min, patch = v, a, b, c
		}
	}
	return maj, min, patch, best >= 0
}

func nodeWant(maj int) string {
	if maj <= 22 {
		return minNode22
	}
	return minNode24
}

func nodeBlocked(maj, min, patch int) bool {
	v := fmt.Sprintf("%d.%d.%d", maj, min, patch)
	switch {
	case maj < 22 || maj == 23:
		return true
	case maj == 22:
		return !atLeastVersion(v, minNode22)
	case maj == 24:
		return !atLeastVersion(v, minNode24)
	}
	return false
}

// nodePins finds a Node.js version requirement whose lowest allowed
// version bundles an OpenSSL without ML-KEM.
func nodePins(base, src string) []VersionPin {
	var start, end int
	switch base {
	case "package.json":
		m := reNodeEngines.FindStringSubmatchIndex(src)
		if m == nil {
			return nil
		}
		start, end = m[2], m[3]
	default: // .nvmrc, .node-version: the first line
		line := strings.SplitN(src, "\n", 2)[0]
		start = len(line) - len(strings.TrimLeft(line, " \t"))
		end = len(strings.TrimRight(line, " \t\r"))
		if end <= start {
			return nil
		}
	}
	r := src[start:end]
	maj, min, patch, ok := nodeMinimum(r)
	if !ok || !nodeBlocked(maj, min, patch) {
		return nil
	}
	pin := VersionPin{Line: lineAt(src, start), What: "node", Version: r, Want: nodeWant(maj), Start: start, End: end, NoRule: true}
	if m := reNodeVer.FindStringSubmatchIndex(strings.TrimSpace(r)); m != nil && !strings.ContainsAny(r[m[0]:m[1]], "x*") {
		// A single simple version: replace its number, keep the operator.
		lead := len(r) - len(strings.TrimLeft(r, " \t"))
		pin.Start, pin.End, pin.NoRule = start+lead+m[4], start+lead+m[1], false
		if m[2] >= 0 && r[lead+m[2]:lead+m[3]] == "v" {
			pin.Start = start + lead + m[4]
		}
	}
	return []VersionPin{pin}
}

func pythonFinding(pins []VersionPin) *Finding {
	if len(pins) == 0 {
		return nil
	}
	f := &Finding{Format: FormatManifest, Migrate: MigrateManual, Line: pins[0].Line, maxRisk: algo.RiskMedium}
	f.addInfo(algo.Info{Name: "cryptography (Python) before 47", Kind: algo.Asymmetric, QuantumVulnerable: true, Risk: algo.RiskMedium,
		Advice: "Allow cryptography 47.0.0 or later: it adds ML-KEM and ML-DSA (cryptography.hazmat.primitives.asymmetric.mlkem, mldsa)."})
	var d []string
	for _, p := range pins {
		d = append(d, fmt.Sprintf("line %d: cryptography %s", p.Line, p.Version))
	}
	f.Detail = strings.Join(d, "; ") + ": no ML-KEM or ML-DSA before 47.0.0"
	f.label("platform", "python")
	f.Advice = "Allow cryptography 47.0.0 or later, then use ML-KEM (with X25519, as a hybrid) and ML-DSA through it."
	return f
}

func nodeFinding(base string, pins []VersionPin) *Finding {
	if len(pins) == 0 {
		return nil
	}
	p := pins[0]
	f := &Finding{Format: FormatManifest, Migrate: MigrateManual, Line: p.Line, maxRisk: algo.RiskMedium}
	info := algo.Classify("X25519")
	info.Name = "X25519 (Node.js " + strings.TrimSpace(p.Version) + " TLS default)"
	info.Risk = min(info.Risk, algo.RiskMedium)
	f.addInfo(info)
	what := "engines.node"
	if base != "package.json" {
		what = base
	}
	f.Detail = fmt.Sprintf("line %d: %s %s: Node.js before %s (22 line) or %s bundles an OpenSSL without ML-KEM, so TLS stays classical by default", p.Line, what, strings.TrimSpace(p.Version), minNode22, minNode24)
	f.label("platform", "node")
	f.Advice = "Require Node.js " + minNode22 + " or later on the 22 line, or " + minNode24 + " or later: the bundled OpenSSL 3.5 offers X25519MLKEM768 first. Node.js 24.7.0 adds ML-KEM to node:crypto."
	return f
}

func moreManifest(name, src string) *Finding {
	base := strings.ToLower(filepath.Base(name))
	switch {
	case isPythonManifest(base):
		return pythonFinding(pythonPins(base, src))
	case isNodeManifest(base):
		return nodeFinding(base, nodePins(base, src))
	}
	return nil
}

func moreOldVersions(name, src string) []VersionPin {
	base := strings.ToLower(filepath.Base(name))
	switch {
	case isPythonManifest(base):
		return pythonPins(base, src)
	case isNodeManifest(base):
		return nodePins(base, src)
	}
	return nil
}
