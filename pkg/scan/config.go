// SPDX-License-Identifier: FSL-1.1-ALv2

package scan

import (
	"bytes"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/miteshpant/rewrap/pkg/algo"
)

// Server configuration and dependency files that keep a program on
// classical key exchange, found in a repository or on a server's disk
// before anything is deployed: the input of the AI migration agent (each
// task starts from a finding with a file and a line) as well as a finding
// of its own.
//
// Only what the file decides is reported. A TLS server that does not list
// its groups uses its library's default, which on OpenSSL 3.5 and later
// already includes X25519MLKEM768, so no list is not a finding; a list that
// leaves out every post-quantum group is.

// Formats for server configuration and dependency files.
const (
	FormatTLSConfig = "TLS server configuration"
	FormatSSHConfig = "SSH server configuration"
	FormatManifest  = "Dependency manifest"
)

// docFile are documentation formats: an example configuration in a README
// or a guide is not a server's configuration.
var docFile = map[string]bool{".md": true, ".markdown": true, ".rst": true, ".adoc": true, ".txt": true, ".html": true, ".htm": true}

// pqGroups are post-quantum (hybrid) key exchange names, lower case, as TLS
// and OpenSSH configurations spell them.
var pqGroups = map[string]bool{
	"x25519mlkem768": true, "secp256r1mlkem768": true, "secp384r1mlkem1024": true,
	"mlkem768x25519-sha256": true, "mlkem1024nistp384-sha384": true, "mlkem768nistp256-sha256": true,
	"sntrup761x25519-sha512": true, "sntrup761x25519-sha512@openssh.com": true,
}

// groupName gives a configuration's group name in the form algo.Classify
// knows (P-256 is "prime256v1" to OpenSSL, "P-256" to Envoy, "secp256r1"
// to Caddy).
func groupName(g string) string {
	switch u := strings.ToUpper(strings.TrimSpace(g)); u {
	case "P-256", "P256", "PRIME256V1", "SECP256R1":
		return "ECDH-P256"
	case "P-384", "P384", "SECP384R1":
		return "ECDH-P384"
	case "P-521", "P521", "SECP521R1":
		return "ECDH-P521"
	case "X25519MLKEM768", "SECP256R1MLKEM768", "SECP384R1MLKEM1024", "X25519", "X448":
		return u
	}
	return strings.TrimSpace(g)
}

// directive is one setting that lists key exchange groups.
type directive struct {
	line     int
	platform string
	text     string   // the setting as written
	groups   []string // as written
	removes  bool     // OpenSSH "-" list: these are taken out of the defaults
}

var (
	reNginx    = regexp.MustCompile(`(?m)^[ \t]*ssl_ecdh_curve[ \t]+([^;#\n]+);`)
	reIngress  = regexp.MustCompile(`(?m)^[ \t]*ssl-ecdh-curve:[ \t]*["']?([^"'#\n]+?)["']?[ \t]*$`)
	reApache   = regexp.MustCompile(`(?mi)^[ \t]*SSLOpenSSLConfCmd[ \t]+(?:Groups|Curves)[ \t]+"?([^"\s#]+)`)
	reHAGlobal = regexp.MustCompile(`(?m)^[ \t]*ssl-default-bind-curves[ \t]+(\S+)`)
	reHABind   = regexp.MustCompile(`(?m)^[ \t]*bind[ \t][^\n#]*?\bcurves[ \t]+(\S+)`)
	reCaddy    = regexp.MustCompile(`(?m)^[ \t]*curves[ \t]+([^\n#}]+)`)
	reSSHKex   = regexp.MustCompile(`(?mi)^[ \t]*KexAlgorithms[ \t=]+(\S+)`)
	reEnvoy    = regexp.MustCompile(`(?m)^([ \t]*)ecdh_curves:[ \t]*(\[[^\]\n]*\])?[ \t]*$`)
	reYAMLItem = regexp.MustCompile(`^([ \t]*)-[ \t]+["']?([^"'#\s]+)`)
)

func lineAt(src string, off int) int { return 1 + strings.Count(src[:off], "\n") }

func splitGroups(s string, seps string) []string {
	var out []string
	for _, g := range strings.FieldsFunc(s, func(r rune) bool { return strings.ContainsRune(seps, r) }) {
		if g = strings.Trim(strings.TrimSpace(g), `"'`); g != "" {
			out = append(out, g)
		}
	}
	return out
}

// configDirectives finds every setting in a configuration file that lists
// key exchange groups.
func configDirectives(name, src string) []directive {
	var out []directive
	add := func(re *regexp.Regexp, platform, seps string) {
		for _, m := range re.FindAllStringSubmatchIndex(src, -1) {
			out = append(out, directive{line: lineAt(src, m[0]), platform: platform,
				text: strings.TrimSpace(src[m[0]:m[1]]), groups: splitGroups(src[m[2]:m[3]], seps)})
		}
	}
	add(reNginx, "nginx", ":")
	add(reIngress, "ingress-nginx", ":")
	add(reApache, "apache", ":,")
	add(reHAGlobal, "haproxy", ":")
	add(reHABind, "haproxy", ":")
	if base := strings.ToLower(filepath.Base(name)); strings.HasPrefix(base, "caddyfile") {
		add(reCaddy, "caddy", " \t")
	}
	for _, m := range reSSHKex.FindAllStringSubmatchIndex(src, -1) {
		v := src[m[2]:m[3]]
		d := directive{line: lineAt(src, m[0]), platform: "openssh", text: strings.TrimSpace(src[m[0]:m[1]])}
		switch v[0] {
		case '+', '^':
			continue // added to the defaults, which keep the post-quantum methods
		case '-':
			d.removes = true
			v = v[1:]
		}
		d.groups = splitGroups(v, ",")
		out = append(out, d)
	}
	// Envoy: ecdh_curves: [X25519, P-256] or a YAML list under it.
	lines := strings.Split(src, "\n")
	for i, l := range lines {
		m := reEnvoy.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		d := directive{line: i + 1, platform: "envoy", text: strings.TrimSpace(l)}
		if m[2] != "" {
			d.groups = splitGroups(strings.Trim(m[2], "[]"), ", ")
		} else {
			for _, next := range lines[i+1:] {
				im := reYAMLItem.FindStringSubmatch(next)
				// YAML lets list items sit at the key's own indent.
				if im == nil || len(im[1]) < len(m[1]) {
					break
				}
				d.groups = append(d.groups, im[2])
			}
		}
		if len(d.groups) > 0 {
			out = append(out, d)
		}
	}
	return out
}

// configAdvice says what to change, per platform (rewrap remediate has the
// full configuration).
var configAdvice = map[string]string{
	"nginx":         "Put X25519MLKEM768 first and keep X25519 as the fallback: ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1; (nginx linked against OpenSSL 3.5 or later; rewrap remediate nginx).",
	"ingress-nginx": `Set ssl-ecdh-curve: "X25519MLKEM768:X25519:prime256v1" (a controller built with OpenSSL 3.5 or later; rewrap remediate ingress-nginx).`,
	"apache":        "Put X25519MLKEM768 first: SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1 (mod_ssl with OpenSSL 3.5 or later; rewrap remediate apache).",
	"haproxy":       "Put X25519MLKEM768 first: curves X25519MLKEM768:X25519:P-256 (HAProxy built with OpenSSL 3.5 or later or AWS-LC; rewrap remediate haproxy).",
	"caddy":         "Put x25519mlkem768 first in curves, or remove the line: Caddy's default already includes it (rewrap remediate caddy).",
	"envoy":         "Put X25519MLKEM768 first in ecdh_curves, keeping X25519 as the fallback (rewrap remediate envoy).",
	"openssh":       "Put mlkem768x25519-sha256 first in KexAlgorithms (OpenSSH 9.9 or later), or use KexAlgorithms +... to keep the defaults, which include it.",
}

// detectServerConfig reports TLS and SSH server configurations that list
// key exchange groups without a post-quantum one.
func detectServerConfig(name string, data []byte, _ Options) *Finding {
	if bytes.IndexByte(data, 0) >= 0 || docFile[strings.ToLower(filepath.Ext(name))] {
		return nil // binary, or documentation that shows a configuration
	}
	src := string(data)
	var bad []directive
	for _, d := range configDirectives(name, src) {
		var pq []string
		for _, g := range d.groups {
			if pqGroups[strings.ToLower(g)] {
				pq = append(pq, g)
			}
		}
		if d.removes {
			if len(pq) > 0 {
				d.groups = pq // what it takes away
				bad = append(bad, d)
			}
			continue
		}
		if len(pq) == 0 {
			bad = append(bad, d)
		}
	}
	if len(bad) == 0 {
		return nil
	}
	format := FormatTLSConfig
	if bad[0].platform == "openssh" {
		format = FormatSSHConfig
	}
	f := &Finding{Format: format, Migrate: MigrateManual, Line: bad[0].line}
	seen := map[string]bool{}
	var details []string
	for i, d := range bad {
		if len(d.text) > 200 {
			d.text = d.text[:200] + "…"
		}
		if i == 10 {
			details = append(details, fmt.Sprintf("and %d more", len(bad)-10))
		}
		if d.removes {
			if i < 10 {
				details = append(details, fmt.Sprintf("line %d: %s removes the post-quantum methods (%s)", d.line, d.text, strings.Join(d.groups, ", ")))
			}
			if !seen["removed"] {
				seen["removed"] = true
				f.add("curve25519-sha256") // what is left is classical
			}
			continue
		}
		if i < 10 {
			details = append(details, fmt.Sprintf("line %d: %s (no post-quantum group)", d.line, d.text))
		}
		for _, g := range d.groups {
			if n := groupName(g); !seen[n] {
				seen[n] = true
				f.add(n)
			}
		}
	}
	f.Detail = strings.Join(details, "; ")
	f.label("platform", bad[0].platform)
	f.Advice = configAdvice[bad[0].platform]
	return f
}

// ---------------------------------------------------------------- manifests

var (
	reGoDirective = regexp.MustCompile(`(?m)^go[ \t]+(\d+\.\d+)(?:\.\d+)?[ \t]*$`)
	reToolchain   = regexp.MustCompile(`(?m)^toolchain[ \t]+go(\d+\.\d+)`)
	reMavenBC     = regexp.MustCompile(`(?s)<artifactId>\s*(bc(?:prov|pkix|util|tls)-jdk1[58]on)\s*</artifactId>\s*<version>\s*([^<\s]+)\s*</version>`)
	reMavenProp   = regexp.MustCompile(`^\$\{([^}]+)\}$`)
	reGradleBC    = regexp.MustCompile(`org\.bouncycastle:(bc(?:prov|pkix|util|tls)-jdk1[58]on):([0-9][^'"\s)]*)`)
)

// atLeastVersion reports whether version a is at least b (numeric parts).
func atLeastVersion(a, b string) bool {
	num := func(s string) []int {
		var out []int
		for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == '.' || r == '-' || r == '_' }) {
			n, i := 0, 0
			for ; i < len(p) && p[i] >= '0' && p[i] <= '9'; i++ {
				n = n*10 + int(p[i]-'0')
			}
			if i == 0 {
				break
			}
			out = append(out, n)
		}
		return out
	}
	x, y := num(a), num(b)
	for i := range y {
		v := 0
		if i < len(x) {
			v = x[i]
		}
		if v != y[i] {
			return v > y[i]
		}
	}
	return true
}

// Minimum versions, from the capability matrix (rewrap libs --matrix,
// docs/capabilities.md).
const (
	minGo           = "1.24"
	minBouncyCastle = "1.79"
)

// detectManifest reports dependency files that pin a toolchain or library
// older than its first post-quantum release: go.mod below Go 1.24
// (X25519MLKEM768 on by default in crypto/tls) and Bouncy Castle below
// 1.79 (ML-KEM, ML-DSA, SLH-DSA), in Maven and Gradle builds.
func detectManifest(name string, data []byte, _ Options) *Finding {
	base := strings.ToLower(filepath.Base(name))
	src := string(data)
	switch {
	case base == "go.mod":
		m := reGoDirective.FindStringSubmatchIndex(src)
		if m == nil {
			return nil
		}
		ver := src[m[2]:m[3]]
		if t := reToolchain.FindStringSubmatch(src); t != nil && atLeastVersion(t[1], ver) {
			ver = t[1] // the toolchain the module builds with
		}
		if atLeastVersion(ver, minGo) {
			return nil
		}
		f := &Finding{Format: FormatManifest, Migrate: MigrateManual, Line: lineAt(src, m[0])}
		kex := "X25519"
		note := "classical key exchange by default"
		if atLeastVersion(ver, "1.23") {
			kex, note = "X25519Kyber768Draft00", "the pre-standard Kyber draft by default"
		}
		// A build setting, not data under a weak key: medium at most.
		info := algo.Classify(kex)
		info.Name = fmt.Sprintf("%s (Go %s crypto/tls default)", kex, ver)
		info.Risk = min(info.Risk, algo.RiskMedium)
		f.addInfo(info)
		f.Detail = fmt.Sprintf("line %d: go %s: crypto/tls uses %s", f.Line, ver, note)
		f.label("platform", "go")
		f.label("toolchain", "go"+ver)
		f.Advice = "Raise the go directive to 1.24 or later: crypto/tls then offers X25519MLKEM768 by default and crypto/mlkem is available (Go 1.24 release notes)."
		return f
	case base == "pom.xml" || strings.HasSuffix(base, ".pom"):
		var hits []string
		line := 0
		for _, m := range reMavenBC.FindAllStringSubmatchIndex(src, -1) {
			art, ver := src[m[2]:m[3]], src[m[4]:m[5]]
			if p := reMavenProp.FindStringSubmatch(ver); p != nil {
				pm := regexp.MustCompile(`<` + regexp.QuoteMeta(p[1]) + `>\s*([^<\s]+)\s*</` + regexp.QuoteMeta(p[1]) + `>`).FindStringSubmatch(src)
				if pm == nil {
					continue // set outside this file: not known here
				}
				ver = pm[1]
			}
			if !atLeastVersion(ver, minBouncyCastle) {
				if line == 0 {
					line = lineAt(src, m[4])
				}
				hits = append(hits, fmt.Sprintf("line %d: %s %s", lineAt(src, m[4]), art, ver))
			}
		}
		return bcFinding(line, hits)
	case base == "build.gradle" || base == "build.gradle.kts" || base == "libs.versions.toml":
		var hits []string
		line := 0
		for _, m := range reGradleBC.FindAllStringSubmatchIndex(src, -1) {
			art, ver := src[m[2]:m[3]], src[m[4]:m[5]]
			if !atLeastVersion(ver, minBouncyCastle) {
				if line == 0 {
					line = lineAt(src, m[0])
				}
				hits = append(hits, fmt.Sprintf("line %d: %s %s", lineAt(src, m[0]), art, ver))
			}
		}
		return bcFinding(line, hits)
	}
	return nil
}

func bcFinding(line int, hits []string) *Finding {
	if len(hits) == 0 {
		return nil
	}
	f := &Finding{Format: FormatManifest, Migrate: MigrateManual, Line: line}
	f.addInfo(algo.Info{Name: "Bouncy Castle before 1.79", Kind: algo.Asymmetric, QuantumVulnerable: true, Risk: algo.RiskMedium,
		Advice: "Upgrade Bouncy Castle to 1.79 or later for ML-KEM, ML-DSA and SLH-DSA (FIPS 203, 204, 205)."})
	f.Detail = strings.Join(hits, "; ") + ": no ML-KEM or ML-DSA before 1.79"
	f.label("platform", "java")
	f.Advice = "Upgrade Bouncy Castle to 1.79 or later (Bouncy Castle 1.79 release notes), then use ML-KEM and ML-DSA through it."
	return f
}
