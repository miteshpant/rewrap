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

// draftGroups are the pre-standard Kyber hybrids (before ML-KEM, FIPS
// 203): post-quantum, but to be replaced.
var draftGroups = map[string]bool{
	"x25519kyber768draft00": true, "x25519kyber768": true, "p256kyber768draft00": true, "secp256r1kyber768draft00": true,
	"x25519kyber512draft00": true, "x25519_kyber768": true, "x25519kyber768-sha256": true,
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
	draft    bool     // the list's only post-quantum groups are the Kyber draft
	// Where the list is in the file, for a fix: [start, end) of the value,
	// or for a YAML list the offset of its first item and that item's
	// indent.
	start, end int
	itemAt     int
	itemIndent string
}

// KexSetting is a configuration setting that lists key exchange groups,
// with where its value is, for a fixer (pkg/fix).
type KexSetting struct {
	Line        int
	Platform    string
	Groups      []string
	Removes     bool // OpenSSH "-": the groups are taken out of the defaults
	PostQuantum bool
	Start, End  int    // the value's byte range; End == Start for a YAML list
	ItemAt      int    // YAML list: offset of the first item (-1 if inline)
	ItemIndent  string // YAML list: the items' indent
}

// KexSettings returns every key exchange setting of a configuration file.
func KexSettings(name string, data []byte) []KexSetting {
	var out []KexSetting
	for _, d := range configDirectives(name, string(data)) {
		pq := false
		for _, g := range d.groups {
			pq = pq || pqGroups[strings.ToLower(g)]
		}
		out = append(out, KexSetting{Line: d.line, Platform: d.platform, Groups: d.groups, Removes: d.removes, PostQuantum: pq,
			Start: d.start, End: d.end, ItemAt: d.itemAt, ItemIndent: d.itemIndent})
	}
	return out
}

// IsPostQuantumGroup reports whether a key exchange name is post-quantum.
func IsPostQuantumGroup(g string) bool { return pqGroups[strings.ToLower(g)] }

var (
	// nginx allows directives after "{" or ";" on one line.
	// A directive may continue on the next lines, up to its ";".
	reNginx        = regexp.MustCompile(`(?m)(?:^|[{;])[ \t]*ssl_ecdh_curve\s+([^;#{}]+);`)
	reNginxConfCmd = regexp.MustCompile(`(?mi)(?:^|[{;])[ \t]*ssl_conf_command\s+(?:Groups|Curves)\s+([^;#{}]+);`)
	// OpenSSL's configuration file (openssl.cnf): Groups = in a section
	// that system_default or an application loads.
	reOpenSSLCnf = regexp.MustCompile(`(?mi)^[ \t]*(?:Groups|Curves)[ \t]*=[ \t]*([^\s#;]+)`)
	reIngress    = regexp.MustCompile(`(?m)^[ \t]*ssl-ecdh-curve:[ \t]*["']?([^"'#\n]+?)["']?[ \t]*$`)
	reApache     = regexp.MustCompile(`(?mi)^[ \t]*SSLOpenSSLConfCmd[ \t]+(?:Groups|Curves)[ \t]+"?([^"\s#]+)`)
	reHAGlobal   = regexp.MustCompile(`(?m)^[ \t]*ssl-default-bind-curves[ \t]+(\S+)`)
	reHABind     = regexp.MustCompile(`(?m)^[ \t]*bind[ \t][^\n#]*?\bcurves[ \t]+(\S+)`)
	reCaddy      = regexp.MustCompile(`(?m)^[ \t]*curves[ \t]+([^\n#}]+)`)
	reSSHKex     = regexp.MustCompile(`(?mi)^[ \t]*KexAlgorithms[ \t=]+(\S+)`)
	reEnvoy      = regexp.MustCompile(`(?m)^([ \t]*)ecdh_curves:[ \t]*(\[[^\]\n]*\])?[ \t]*$`)
	reYAMLItem   = regexp.MustCompile(`^([ \t]*)-[ \t]+["']?([^"'#\s]+)`)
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
	if docFile[strings.ToLower(filepath.Ext(name))] || isCodeName(name) {
		// Documentation that shows a configuration, or a program that
		// writes one (a string in Python is not sshd_config).
		return nil
	}
	var out []directive
	add := func(re *regexp.Regexp, platform, seps string) {
		for _, m := range re.FindAllStringSubmatchIndex(src, -1) {
			// A value may span lines (nginx); its range ends at its last
			// group, so a fix keeps the layout.
			start, end := m[2], m[3]
			for end > start && strings.ContainsRune(" \t\r\n", rune(src[end-1])) {
				end--
			}
			out = append(out, directive{line: lineAt(src, m[0]), platform: platform,
				text: strings.Join(strings.Fields(src[m[0]:m[1]]), " "), groups: splitGroups(src[start:end], seps+" \t\r\n"),
				start: start, end: end, itemAt: -1})
		}
	}
	add(reNginx, "nginx", ":")
	add(reNginxConfCmd, "nginx", ":")
	if base := strings.ToLower(filepath.Base(name)); strings.HasSuffix(base, ".cnf") || strings.Contains(base, "openssl") && strings.HasSuffix(base, ".conf") {
		add(reOpenSSLCnf, "openssl", ":,")
	}
	add(reIngress, "ingress-nginx", ":")
	add(reApache, "apache", ":,")
	add(reHAGlobal, "haproxy", ":")
	add(reHABind, "haproxy", ":")
	if base := strings.ToLower(filepath.Base(name)); strings.HasPrefix(base, "caddyfile") {
		add(reCaddy, "caddy", " \t")
	}
	for _, m := range reSSHKex.FindAllStringSubmatchIndex(src, -1) {
		v := src[m[2]:m[3]]
		d := directive{line: lineAt(src, m[0]), platform: "openssh", text: strings.TrimSpace(src[m[0]:m[1]]), start: m[2], end: m[3], itemAt: -1}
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
	off := 0
	for i, l := range lines {
		lineStart := off
		off += len(l) + 1
		m := reEnvoy.FindStringSubmatchIndex(l)
		if m == nil {
			continue
		}
		indent := l[m[2]:m[3]]
		d := directive{line: i + 1, platform: "envoy", text: strings.TrimSpace(l), itemAt: -1}
		if m[4] >= 0 {
			d.groups = splitGroups(strings.Trim(l[m[4]:m[5]], "[]"), ", ")
			d.start, d.end = lineStart+m[4]+1, lineStart+m[5]-1 // inside the brackets
		} else {
			itemOff := off
			for _, next := range lines[i+1:] {
				im := reYAMLItem.FindStringSubmatch(next)
				// YAML lets list items sit at the key's own indent.
				if im == nil || len(im[1]) < len(indent) {
					break
				}
				if d.itemAt < 0 {
					d.itemAt, d.itemIndent = itemOff, im[1]
				}
				d.groups = append(d.groups, im[2])
				itemOff += len(next) + 1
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
	"openssl":       "Put X25519MLKEM768 first in Groups (OpenSSL 3.5 or later): Groups = X25519MLKEM768:X25519:P-256.",
	"openssh":       "Put mlkem768x25519-sha256 first in KexAlgorithms (OpenSSH 9.9 or later), or use KexAlgorithms +... to keep the defaults, which include it.",
}

// detectServerConfig reports TLS and SSH server configurations that list
// key exchange groups without a post-quantum one.
func detectServerConfig(name string, data []byte, _ Options) *Finding {
	if bytes.IndexByte(data, 0) >= 0 || docFile[strings.ToLower(filepath.Ext(name))] {
		return nil // binary, or documentation that shows a configuration
	}
	src := string(data)
	var bad, good []directive
	for _, d := range configDirectives(name, src) {
		if len(d.groups) == 1 && strings.EqualFold(d.groups[0], "auto") {
			continue // nginx "auto": the library's default list, like none
		}
		var pq, draft []string
		for _, g := range d.groups {
			if pqGroups[strings.ToLower(g)] {
				pq = append(pq, g)
			}
			if draftGroups[strings.ToLower(g)] {
				draft = append(draft, g)
			}
		}
		if len(pq) == 0 && len(draft) > 0 && !d.removes {
			// Post-quantum, but the pre-standard Kyber draft: reported
			// for it alone, not as classical key exchange.
			d.groups, d.draft = draft, true
			bad = append(bad, d)
			continue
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
		} else {
			d.groups = pq
			good = append(good, d)
		}
	}
	if len(bad) == 0 {
		// TR-8: a setting that offers post-quantum key exchange is still
		// cryptography in the inventory, at risk none, so a fixed file does
		// not vanish from it.
		return postQuantumConfig(good)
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
		if i < 10 && d.draft {
			details = append(details, fmt.Sprintf("line %d: %s (only the pre-standard Kyber draft, no ML-KEM group)", d.line, d.text))
		} else if i < 10 {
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
	if len(bad) > 1 {
		for _, d := range bad {
			f.Lines = append(f.Lines, d.line)
		}
	}
	f.label("platform", bad[0].platform)
	f.Advice = configAdvice[bad[0].platform]
	return f
}

// ---------------------------------------------------------------- manifests

var (
	reGoDirective = regexp.MustCompile(`(?m)^go[ \t]+(\d+\.\d+)(?:\.\d+)?[ \t]*$`)
	// A godebug directive (block or line) that sets tlsmlkem.
	reMLKEMOff  = regexp.MustCompile(`(?m)^[ \t]*(?:godebug[ \t(]+)?[^/\n]*\btlsmlkem=0\b`)
	reMLKEMOn   = regexp.MustCompile(`(?m)^[ \t]*(?:godebug[ \t(]+)?[^/\n]*\btlsmlkem=1\b`)
	reToolchain = regexp.MustCompile(`(?m)^toolchain[ \t]+go(\d+\.\d+)`)
	// godebug default=go1.21: every GODEBUG default as of that release.
	reGodebugDefault = regexp.MustCompile(`(?m)^[ \t]*(?:godebug[ \t(]+)?[^/\n]*\bdefault=go(\d+\.\d+)`)
	reMavenBC        = regexp.MustCompile(`(?s)<artifactId>\s*(bc(?:prov|pkix|util|tls)-jdk(?:1[58]on|15to18))\s*</artifactId>\s*<version>\s*([^<\s]+)\s*</version>`)
	reMavenProp      = regexp.MustCompile(`^\$\{([^}]+)\}$`)
	reGradleBC       = regexp.MustCompile(`org\.bouncycastle:(bc(?:prov|pkix|util|tls)-jdk(?:1[58]on|15to18)):([0-9][^'"\s)]*)`)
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
		// crypto/tls's defaults follow the go directive (GODEBUG
		// tlsmlkem defaults to 0 below go 1.24), not the toolchain that
		// builds the module: go 1.21 with toolchain go1.25 is classical.
		ver := src[m[2]:m[3]]
		build := ver
		if t := reToolchain.FindStringSubmatch(src); t != nil && atLeastVersion(t[1], ver) {
			build = t[1]
		}
		// godebug default=go1.21 sets the defaults of an older release,
		// whatever the go line says.
		oldDefault := ""
		if d := reGodebugDefault.FindStringSubmatch(src); d != nil && !atLeastVersion(d[1], minGo) {
			oldDefault = d[1]
		}
		switch {
		case reMLKEMOff.MatchString(src):
			// godebug tlsmlkem=0: classical whatever the go line says
		case reMLKEMOn.MatchString(src):
			return nil
		case oldDefault != "":
			// classical: the defaults of a release before 1.24
		case atLeastVersion(ver, minGo):
			return nil
		}
		f := &Finding{Format: FormatManifest, Migrate: MigrateManual, Line: lineAt(src, m[0]), maxRisk: algo.RiskMedium}
		kex := "X25519"
		note := "classical key exchange by default"
		switch {
		case reMLKEMOff.MatchString(src):
			note = "classical key exchange: godebug tlsmlkem=0 turns X25519MLKEM768 off"
		case oldDefault != "" && atLeastVersion(oldDefault, "1.23"):
			kex, note = "X25519Kyber768Draft00", fmt.Sprintf("the pre-standard Kyber draft: godebug default=go%s keeps the defaults of Go %s", oldDefault, oldDefault)
		case oldDefault != "":
			note = fmt.Sprintf("classical key exchange: godebug default=go%s keeps the defaults of Go %s, without X25519MLKEM768", oldDefault, oldDefault)
		case atLeastVersion(ver, "1.23") && !atLeastVersion(build, minGo):
			kex, note = "X25519Kyber768Draft00", "the pre-standard Kyber draft by default"
		case atLeastVersion(build, minGo):
			note = fmt.Sprintf("classical key exchange by default (built with go%s, but crypto/tls defaults follow the go line)", build)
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
		if oldDefault != "" {
			info := &f.Algorithms[len(f.Algorithms)-1]
			info.Name = fmt.Sprintf("%s (Go %s GODEBUG defaults)", kex, oldDefault)
			f.Line = lineAt(src, reGodebugDefault.FindStringIndex(src)[0])
			f.Detail = fmt.Sprintf("line %d: %s", f.Line, note)
			f.Advice = "Remove godebug default=go" + oldDefault + " (or raise it to go1.24 or later), or add godebug tlsmlkem=1: crypto/tls then offers X25519MLKEM768."
		}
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
	return moreManifest(name, src)
}

func bcFinding(line int, hits []string) *Finding {
	if len(hits) == 0 {
		return nil
	}
	f := &Finding{Format: FormatManifest, Migrate: MigrateManual, Line: line, maxRisk: algo.RiskMedium}
	f.addInfo(algo.Info{Name: "Bouncy Castle before 1.79", Kind: algo.Asymmetric, QuantumVulnerable: true, Risk: algo.RiskMedium,
		Advice: "Upgrade Bouncy Castle to 1.79 or later for ML-KEM, ML-DSA and SLH-DSA (FIPS 203, 204, 205)."})
	f.Detail = strings.Join(hits, "; ") + ": no ML-KEM or ML-DSA before 1.79"
	f.label("platform", "java")
	f.Advice = "Upgrade Bouncy Castle to 1.79 or later (Bouncy Castle 1.79 release notes), then use ML-KEM and ML-DSA through it."
	return f
}

// VersionPin is a version in a dependency file that is older than its
// first post-quantum release, with where it is, for a fixer (pkg/fix).
type VersionPin struct {
	Line       int
	What       string // "go" or a Bouncy Castle artifact
	Version    string
	Want       string // the first version with post-quantum support, or a newer one the file already uses for a sibling module
	Start, End int    // the version's byte range in the file
	// NoRule: the requirement is a range or an upper bound the fixer does
	// not rewrite; a person (or the agent's model) does.
	NoRule bool
}

// bcVersions lists every literal Bouncy Castle version in a Maven or
// Gradle file, old or new.
func bcVersions(base, src string) []string {
	var out []string
	switch {
	case base == "pom.xml" || strings.HasSuffix(base, ".pom"):
		for _, m := range reMavenBC.FindAllStringSubmatch(src, -1) {
			v := m[2]
			if p := reMavenProp.FindStringSubmatch(v); p != nil {
				pm := regexp.MustCompile(`<` + regexp.QuoteMeta(p[1]) + `>\s*([^<\s]+)\s*</` + regexp.QuoteMeta(p[1]) + `>`).FindStringSubmatch(src)
				if pm == nil {
					continue
				}
				v = pm[1]
			}
			out = append(out, v)
		}
	case base == "build.gradle" || base == "build.gradle.kts" || base == "libs.versions.toml":
		for _, m := range reGradleBC.FindAllStringSubmatch(src, -1) {
			out = append(out, m[2])
		}
	}
	return out
}

// OldVersions returns the versions in a go.mod, pom.xml, build.gradle(.kts)
// or libs.versions.toml older than their first post-quantum release.
func OldVersions(name string, data []byte) []VersionPin {
	base := strings.ToLower(filepath.Base(name))
	src := string(data)
	var out []VersionPin
	switch {
	case base == "go.mod":
		m := reGoDirective.FindStringSubmatchIndex(src)
		if m == nil {
			return nil
		}
		if ver := src[m[2]:m[3]]; !atLeastVersion(ver, minGo) && !reMLKEMOn.MatchString(src) {
			// The go directive's full version (1.22 or 1.22.3) is replaced.
			end := m[3]
			for end < len(src) && (src[end] == '.' || (src[end] >= '0' && src[end] <= '9')) {
				end++
			}
			out = append(out, VersionPin{Line: lineAt(src, m[0]), What: "go", Version: src[m[2]:end], Want: minGo, Start: m[2], End: end})
		}
	case base == "pom.xml" || strings.HasSuffix(base, ".pom"):
		for _, m := range reMavenBC.FindAllStringSubmatchIndex(src, -1) {
			art, ver, start, end := src[m[2]:m[3]], src[m[4]:m[5]], m[4], m[5]
			if p := reMavenProp.FindStringSubmatch(ver); p != nil {
				pm := regexp.MustCompile(`<` + regexp.QuoteMeta(p[1]) + `>\s*([^<\s]+)\s*</` + regexp.QuoteMeta(p[1]) + `>`).FindStringSubmatchIndex(src)
				if pm == nil {
					continue
				}
				ver, start, end = src[pm[2]:pm[3]], pm[2], pm[3]
			}
			if !atLeastVersion(ver, minBouncyCastle) {
				out = append(out, VersionPin{Line: lineAt(src, start), What: art, Version: ver, Want: minBouncyCastle, Start: start, End: end})
			}
		}
	case base == "build.gradle" || base == "build.gradle.kts" || base == "libs.versions.toml":
		for _, m := range reGradleBC.FindAllStringSubmatchIndex(src, -1) {
			if ver := src[m[4]:m[5]]; !atLeastVersion(ver, minBouncyCastle) {
				out = append(out, VersionPin{Line: lineAt(src, m[0]), What: src[m[2]:m[3]], Version: ver, Want: minBouncyCastle, Start: m[4], End: m[5]})
			}
		}
	default:
		out = moreOldVersions(name, src)
	}
	// Bouncy Castle's modules must share one version: when the file
	// already has a newer one, the old ones are raised to it, not to the
	// minimum, so they do not end up mixed.
	want := minBouncyCastle
	for _, v := range bcVersions(base, src) {
		if atLeastVersion(v, want) {
			want = v
		}
	}
	for i := range out {
		if strings.HasPrefix(out[i].What, "bc") && out[i].Want == minBouncyCastle {
			out[i].Want = want
		}
	}
	// A property used by several artifacts is one place to change.
	seen := map[int]bool{}
	uniq := out[:0]
	for _, p := range out {
		if !seen[p.Start] {
			seen[p.Start] = true
			uniq = append(uniq, p)
		}
	}
	return uniq
}

// postQuantumConfig is the finding for a file whose key exchange settings
// all offer a post-quantum group: what they offer, at risk none.
func postQuantumConfig(good []directive) *Finding {
	if len(good) == 0 {
		return nil
	}
	format := FormatTLSConfig
	if good[0].platform == "openssh" {
		format = FormatSSHConfig
	}
	f := &Finding{Format: format, Line: good[0].line}
	seen := map[string]bool{}
	var details []string
	for i, d := range good {
		if i < 10 {
			details = append(details, fmt.Sprintf("line %d: offers %s", d.line, strings.Join(d.groups, ", ")))
		}
		for _, g := range d.groups {
			if n := groupName(g); !seen[n] {
				seen[n] = true
				f.add(n)
			}
		}
		if len(good) > 1 {
			f.Lines = append(f.Lines, d.line)
		}
	}
	f.Detail = strings.Join(details, "; ")
	f.label("platform", good[0].platform)
	return f
}
