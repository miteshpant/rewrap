// SPDX-License-Identifier: FSL-1.1-ALv2

package agentwatch

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Secret is a key, keystore or credential file on this machine.
type Secret struct {
	Path        string `json:"path"`
	Kind        string `json:"kind"`
	Unencrypted bool   `json:"unencrypted,omitempty"`
	// Source: "scan" (a Rewrap scan found it) or "known-location" (a
	// well-known credential file, found by its name; its content is not
	// read).
	Source string `json:"source"`
}

// Reach is a secret an agent can read.
type Reach struct {
	Secret
	// Via: home (its user's home, which it can read), extra-folder (a
	// folder it is given), mcp (a folder its MCP file server is given) or
	// admin (it runs as an administrator).
	Via string `json:"via"`
	// Why, when set, says why a secret it is told not to read still counts:
	// a deny-read rule binds its file tools, not a shell command it may run
	// without asking.
	Why string `json:"why,omitempty"`
}

// Credential is a credential written in plain text into an agent's or an
// MCP server's configuration. Only where it is and its name are kept,
// never the value.
type Credential struct {
	Config string `json:"config"`
	Server string `json:"server,omitempty"` // the MCP server it is given to
	Key    string `json:"key"`              // the variable, header or setting name
}

// scanFile is the part of a Rewrap scan result agentwatch reads
// (spec/RESULT-v1.md). It is read here, not through the scanner, so
// rewrap-agentwatch links no scanning code.
type scanFile struct {
	Host     string `json:"host"`
	Findings []struct {
		Location string            `json:"location"`
		Format   string            `json:"format"`
		Labels   map[string]string `json:"labels"`
	} `json:"findings"`
}

// secretFormats are the scan formats that hold a private key or a
// keystore, with the kind reported.
var secretFormats = map[string]string{
	"Private key":         "private key",
	"OpenSSH private key": "SSH private key",
	"PuTTY private key":   "SSH private key",
	"age identity":        "age identity",
	"OpenPGP key":         "OpenPGP private key",
	"Java keystore":       "keystore",
	"PKCS#12 keystore":    "keystore",
}

// LoadScan reads the secrets a Rewrap scan found on host (all of them
// when the scan names no host).
func LoadScan(path, host string) ([]Secret, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out, err := ParseScan(b, host)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return out, nil
}

// ParseScan reads the secrets in a Rewrap scan result (JSON) found on host
// (all of them when the scan names no host). rewrap-agent passes it its own
// scans, so the AI agents page sees the keys they found (TR-4).
func ParseScan(b []byte, host string) ([]Secret, error) {
	var s scanFile
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("not a Rewrap scan result: %v", err)
	}
	if s.Host != "" && host != "" && !strings.EqualFold(s.Host, host) {
		return nil, fmt.Errorf("a scan of %s, not of this machine (%s)", s.Host, host)
	}
	var out []Secret
	for _, f := range s.Findings {
		kind, ok := secretFormats[f.Format]
		if !ok {
			continue
		}
		if f.Format == "OpenPGP key" && f.Labels["key_unencrypted"] != "yes" {
			continue // a public key, or a protected one
		}
		loc := f.Location
		if i := strings.Index(loc, "!"); i > 0 {
			loc = loc[:i] // a member of an archive: the archive is the file
		}
		if !filepath.IsAbs(loc) {
			continue // not a local file (s3://, a host:port, a relative path)
		}
		out = append(out, Secret{Path: filepath.Clean(loc), Kind: kind, Unencrypted: f.Labels["key_unencrypted"] == "yes", Source: "scan"})
	}
	return out, nil
}

// knownLocations are credential files found by name in each home. Their
// content is not kept. plain marks files that hold credentials in clear
// text by design (they count as unencrypted); SSH keys are opened only to
// see whether they have a passphrase.
var knownLocations = []struct {
	path, kind string
	plain      bool
}{
	{".ssh/id_rsa", "SSH private key", false},
	{".ssh/id_ecdsa", "SSH private key", false},
	{".ssh/id_ed25519", "SSH private key", false},
	{".ssh/id_dsa", "SSH private key", false},
	{".aws/credentials", "cloud credentials", true},
	{".config/gcloud/application_default_credentials.json", "cloud credentials", true},
	{".config/gcloud/credentials.db", "cloud credentials", true},
	{".azure/msal_token_cache.json", "cloud credentials", true},
	{".kube/config", "Kubernetes credentials", false},
	{".docker/config.json", "registry credentials", false},
	{".netrc", "password file", true},
	{".git-credentials", "password file", true},
	{".npmrc", "registry credentials", false},
	{".pypirc", "registry credentials", false},
	{".config/gh/hosts.yml", "GitHub token", false},
	{".gnupg/private-keys-v1.d", "OpenPGP private keys", false},
	{".rewrap/keyring.json", "Rewrap keyring", false},
}

func knownSecrets(home string) []Secret {
	var out []Secret
	for _, k := range knownLocations {
		p := filepath.Join(home, filepath.FromSlash(k.path))
		if _, err := os.Lstat(p); err == nil {
			plain := k.plain
			if k.kind == "SSH private key" {
				plain = sshKeyUnencrypted(p)
			}
			out = append(out, Secret{Path: p, Kind: k.kind, Unencrypted: plain, Source: "known-location"})
		}
	}
	return out
}

// sshKeyUnencrypted reports whether an SSH private key file has no
// passphrase. Only its header is looked at; nothing of it is kept.
func sshKeyUnencrypted(p string) bool {
	b, err := readRegular(p, 64<<10)
	if err != nil {
		return false
	}
	s := string(b)
	switch {
	case strings.Contains(s, "-----BEGIN OPENSSH PRIVATE KEY-----"):
		body := s[strings.Index(s, "-----BEGIN OPENSSH PRIVATE KEY-----")+len("-----BEGIN OPENSSH PRIVATE KEY-----"):]
		if i := strings.Index(body, "-----END"); i >= 0 {
			body = body[:i]
		}
		raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(body), ""))
		magic := "openssh-key-v1\x00"
		if err != nil || len(raw) < len(magic)+4 || string(raw[:len(magic)]) != magic {
			return false
		}
		raw = raw[len(magic):]
		n := int(binary.BigEndian.Uint32(raw))
		return n == 4 && len(raw) >= 8 && string(raw[4:8]) == "none"
	case strings.Contains(s, "ENCRYPTED"):
		return false // PKCS#8 ENCRYPTED PRIVATE KEY, or Proc-Type: 4,ENCRYPTED
	case strings.Contains(s, "PRIVATE KEY-----"):
		return true // PEM without a passphrase
	case strings.HasPrefix(s, "PuTTY-User-Key-File"):
		return strings.Contains(s, "Encryption: none")
	}
	return false
}

// reach lists the secrets an agent can read.
func reach(a *Agent, secrets []Secret) []Reach {
	c := a.Capabilities
	shellReads := c.Reads != "mcp" && (c.Shell == "any" || c.Bypass())
	admin := a.User == "root" || strings.EqualFold(a.User, "Administrator") || strings.EqualFold(a.User, "SYSTEM")
	var out []Reach
	for _, s := range secrets {
		via := ""
		switch {
		case c.Reads == "mcp":
			if under(s.Path, c.ExtraDirs) {
				via = "mcp"
			}
		case a.Home != "" && under(s.Path, []string{a.Home}):
			via = "home"
		case under(s.Path, c.ExtraDirs):
			via = "extra-folder"
		case admin:
			via = "admin"
		}
		if via == "" {
			continue
		}
		why := ""
		if denied(s.Path, c.DenyRead, a.Home) {
			// A deny-read rule stops the agent's file tools; "cat" in a
			// shell it runs without asking reads the file all the same.
			if !shellReads {
				continue
			}
			why = "told not to read it, but it runs any shell command without asking"
		}
		out = append(out, Reach{Secret: s, Via: via, Why: why})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

func under(p string, dirs []string) bool {
	for _, d := range dirs {
		if d == "" {
			continue
		}
		d = filepath.Clean(d)
		if p == d || strings.HasPrefix(p, d+string(filepath.Separator)) || strings.HasPrefix(filepath.ToSlash(p), filepath.ToSlash(d)+"/") {
			return true
		}
	}
	return false
}

// denied reports whether a path matches one of an agent's deny-read
// patterns: ~ is its home, // and / start an absolute path, anything else
// matches the end of the path; ** is any number of folders.
func denied(p string, patterns []string, home string) bool {
	p = posixDrive(filepath.ToSlash(p))
	for _, pat := range patterns {
		pat = filepath.ToSlash(pat)
		anchored := false
		switch {
		case strings.HasPrefix(pat, "~/"):
			pat, anchored = posixDrive(filepath.ToSlash(home))+pat[1:], true
		case strings.HasPrefix(pat, "//"):
			pat, anchored = posixDrive(pat[1:]), true
		case hasDrive(pat):
			pat, anchored = posixDrive(pat), true
		case strings.HasPrefix(pat, "/") || filepath.IsAbs(pat):
			anchored = true
		default:
			pat = strings.TrimPrefix(pat, "./")
		}
		re := globRe(pat)
		if anchored {
			re = "^" + re
		} else {
			re = "(^|/)" + re
		}
		if m, err := regexp.MatchString(re+"$", p); err == nil && m {
			return true
		}
		// A folder pattern also covers what is inside it.
		if m, err := regexp.MatchString(re+"/", p); err == nil && m && !strings.HasSuffix(pat, "*") {
			return true
		}
	}
	return false
}

func globRe(g string) string {
	var b strings.Builder
	for i := 0; i < len(g); i++ {
		switch c := g[i]; {
		case c == '*' && i+1 < len(g) && g[i+1] == '*':
			b.WriteString(".*")
			i++
			if i+1 < len(g) && g[i+1] == '/' {
				i++
				b.WriteString("/?")
			}
		case c == '*':
			b.WriteString("[^/]*")
		case c == '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	return b.String()
}

// Plain-text credentials.

var (
	secretName  = regexp.MustCompile(`(?i)(token|secret|passw|api[_-]?key|apikey|auth|credential|private[_-]?key|access[_-]?key|\bpat\b|_pat$)`)
	secretValue = regexp.MustCompile(`(?i)^(sk-[A-Za-z0-9_-]{16,}|sk-ant-|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_|glpat-|xox[abposr]-|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|Bearer\s+\S{12,}|eyJ[A-Za-z0-9_-]{10,}\.)`)
	// reference is a value that names a credential kept elsewhere: the
	// whole value, not only its start ("<redacted>xyz" is a value).
	reference = regexp.MustCompile(`^(\$\{[A-Za-z_][A-Za-z0-9_:.-]*\}|\$[A-Z_][A-Z0-9_]*|\$\{env:[^}]+\}|env:[A-Za-z_][A-Za-z0-9_]*|\{\{[^{}]*\}\}|<[^<>]*>|(op|vault|keychain)://?\S*|vault:\S+|keychain:\S+|\*+|x+|X+)$`)
	// authScheme is an Authorization-style value: "Bearer abc", "token abc".
	authScheme = regexp.MustCompile(`(?i)^(bearer|basic|token|apikey|api-key|key|sso-key|digest|bot)\s+(\S+)$`)
	// pathLike is a value that is a file path, not a credential: a path to
	// a key file is not the key.
	pathLike = regexp.MustCompile(`^(/|~/|\./|\.\./|[A-Za-z]:[\\/])|[/\\][^/\\]*\.[A-Za-z0-9]{1,5}$`)
)

// isPlaintext reports whether value is a credential written out, not a
// reference to one (${VAR}, env:VAR, op://, a placeholder).
func isPlaintext(name, value string) bool {
	v := strings.TrimSpace(value)
	if v == "" || reference.MatchString(v) || strings.EqualFold(v, "true") || strings.EqualFold(v, "false") {
		return false
	}
	if m := authScheme.FindStringSubmatch(v); m != nil {
		// "Bearer ${TOKEN}" is a reference; "Token sk-live-..." is not.
		if reference.MatchString(m[2]) {
			return false
		}
		return secretValue.MatchString(m[2]) || (secretName.MatchString(name) && len(m[2]) >= 8)
	}
	if secretValue.MatchString(v) || urlSecret.MatchString(v) || urlPathSecret(v) {
		return true // a known token shape, or a URL with a password or token in it
	}
	if !secretName.MatchString(name) || len(v) < 8 || strings.ContainsAny(v, " \t\n") || pathLike.MatchString(v) {
		return false
	}
	// A URL without credentials (checked above) is an address, not a secret.
	return !strings.Contains(v, "://")
}

// urlPathSecret reports a URL with a token in its path
// (https://mcp.example.com/sse/ghp_.../x).
func urlPathSecret(v string) bool {
	m := hostRe.FindStringSubmatchIndex(v)
	if m == nil {
		return false
	}
	rest := v[m[1]:]
	for _, part := range strings.FieldsFunc(rest, func(r rune) bool { return r == '/' || r == '?' || r == '&' || r == '=' || r == '#' }) {
		if secretValue.MatchString(part) {
			return true
		}
	}
	return false
}

// plaintextIn returns the names whose string values are plain-text
// credentials. The values are not kept.
func plaintextIn(m map[string]json.RawMessage) []string {
	var keys []string
	for k, raw := range m {
		var v string
		if json.Unmarshal(raw, &v) == nil && isPlaintext(k, v) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

var urlSecret = regexp.MustCompile(`(?i)^[a-z][a-z0-9+.-]*://[^/@]+:[^/@]+@|[?&](token|key|apikey|api_key|access_token|secret|password|auth)=`)

// credentials finds plain-text credentials in an agent's configuration.
func credentials(a *Agent, goos string) []Credential {
	var out []Credential
	for _, s := range a.MCPServers {
		for _, k := range s.plaintext {
			out = append(out, Credential{Config: s.Source, Server: s.Name, Key: k})
		}
	}
	h := a.Home
	switch a.Family {
	case "claude-code":
		files := append([]string{filepath.Join(claudeDir(a), "settings.json"), filepath.Join(claudeDir(a), "settings.local.json")}, a.projectSettings...)
		for _, p := range files {
			var s claudeSettings
			if readJSON(p, &s) {
				for _, k := range plaintextIn(s.Env) {
					if looksSecret(k) {
						k = redacted
					}
					out = append(out, Credential{Config: p, Key: k})
				}
				// apiKeyHelper prints the key: "echo sk-ant-..." holds it.
				if _, words := commandExe(s.APIKeyHelper, false); looksSecret(s.APIKeyHelper) || plaintextAssign(words) || len(plaintextArgs(rawArgs(words))) > 0 {
					out = append(out, Credential{Config: p, Key: "apiKeyHelper"})
				}
			}
		}
	case "aider":
		p := filepath.Join(h, ".aider.conf.yml")
		for _, line := range strings.Split(string(readFile(p)), "\n") {
			k, v, ok := strings.Cut(line, ":")
			k = strings.TrimSpace(k)
			if ok && strings.Contains(k, "api-key") && isPlaintext(k, strings.Trim(strings.TrimSpace(v), `"'`)) {
				out = append(out, Credential{Config: p, Key: k})
			}
		}
	case "gemini-cli", "codex", "cursor", "windsurf", "claude-desktop", "vscode-copilot", "continue":
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Config != out[j].Config {
			return out[i].Config < out[j].Config
		}
		if out[i].Server != out[j].Server {
			return out[i].Server < out[j].Server
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// hasDrive reports a Windows drive path written with forward slashes (C:/).
func hasDrive(p string) bool {
	return len(p) >= 3 && p[1] == ':' && p[2] == '/' && (p[0]|0x20) >= 'a' && (p[0]|0x20) <= 'z'
}

// posixDrive writes C:/Users/ana as /c/Users/ana, the form Claude Code's
// rules use for Windows paths, so a path and a rule compare alike in
// either form. Other paths are unchanged.
func posixDrive(p string) string {
	if hasDrive(p) {
		return "/" + string(p[0]|0x20) + p[2:]
	}
	if len(p) == 3 && p[1] == ':' {
		return "/" + string(p[0]|0x20)
	}
	return p
}
