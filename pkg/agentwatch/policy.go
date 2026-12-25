// SPDX-License-Identifier: FSL-1.1-ALv2

package agentwatch

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Policy says which agents and settings are allowed. Every field is
// optional; Baseline is used when no policy is given.
type Policy struct {
	Name string `json:"name,omitempty"`
	// Dropped lists protected paths a stored policy held that this
	// version refuses; they are left out (ParseStoredPolicy).
	Dropped []string `json:"dropped_protected_paths,omitempty"`
	// AllowedFamilies lists the agent families allowed (empty: any).
	AllowedFamilies []string `json:"allowed_families,omitempty"`
	// MinVersions are the oldest allowed version per family.
	MinVersions map[string]string `json:"min_versions,omitempty"`
	// Bypass: "forbid" (default) or "allow" acting without asking and
	// without a sandbox.
	Bypass string `json:"bypass,omitempty"`
	// SecretsInReach: "unencrypted" (default: an agent may not reach an
	// unencrypted key), "any" (no key or credential file), or "off".
	SecretsInReach string `json:"secrets_in_reach,omitempty"`
	// ProtectedPaths are the resources an administrator protects (deny-read
	// patterns, like /srv/keys/** or ~/.ssh/**): an agent that can reach
	// one is a high violation, one whose own log shows it touched one is
	// critical, and alerts go out for both.
	ProtectedPaths []string `json:"protected_paths,omitempty"`
	// ForbiddenPaths are paths no agent may reach, as deny-read patterns
	// (~/.ssh/**, /srv/keys/**). An agent that can read a secret under one,
	// or is given a folder under one, violates it.
	ForbiddenPaths []string `json:"forbidden_paths,omitempty"`
	// AllowedMCP, when set, lists the MCP servers allowed: by name, by
	// command (npx, uvx, /usr/local/bin/mcp-files) or by host. Any other
	// is an unvetted MCP server.
	AllowedMCP *struct {
		Names    []string `json:"names,omitempty"`
		Commands []string `json:"commands,omitempty"`
		Hosts    []string `json:"hosts,omitempty"`
	} `json:"allowed_mcp,omitempty"`
	// NoShellHosts are machines (globs) where no agent may run shell
	// commands without asking: build servers, production jump hosts.
	NoShellHosts []string `json:"no_shell_hosts,omitempty"`
	// PlaintextCredentials: "forbid" (default) or "allow".
	PlaintextCredentials string `json:"plaintext_credentials,omitempty"`
	// SecretsTouched: "forbid" (default) or "allow" an agent's own log
	// showing it reading, writing or naming in a command a key or
	// credential file (only checked when logs are read).
	SecretsTouched string `json:"secrets_touched,omitempty"`
	// UnknownAgents: "report" (default) or "off" processes that look like
	// AI agents agentwatch does not recognize; IgnoreUnknown lists
	// executables (bare names) not to report.
	UnknownAgents string   `json:"unknown_agents,omitempty"`
	IgnoreUnknown []string `json:"ignore_unknown,omitempty"`
	// RequireOwner: true (default) reports unowned agents.
	RequireOwner *bool `json:"require_owner,omitempty"`
}

// Violation is one way an agent breaks the policy.
type Violation struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"` // low, medium, high, critical
	Message  string `json:"message"`
}

// Baseline is the built-in policy: no bypass mode, no agent that can
// reach an unencrypted key, no plain-text credentials in agent configs,
// and an owner for every agent.
func Baseline() Policy {
	yes := true
	return Policy{Name: "baseline", Bypass: "forbid", SecretsInReach: "unencrypted", PlaintextCredentials: "forbid", SecretsTouched: "forbid", RequireOwner: &yes}
}

// LoadPolicy reads a policy file. Unknown fields are refused, so a typo
// does not silently turn a rule off.
func LoadPolicy(path string) (Policy, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, err
	}
	p, err := ParsePolicy(b, path)
	if err != nil {
		return Policy{}, fmt.Errorf("%s: %v", path, err)
	}
	return p, nil
}

// ParsePolicy reads a policy; name is used when it names none.
func ParsePolicy(b []byte, name string) (Policy, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var p Policy
	if err := dec.Decode(&p); err != nil {
		return Policy{}, err
	}
	if p.Name == "" {
		p.Name = name
	}
	for k, v := range map[string][]string{
		"bypass":                {p.Bypass, "", "forbid", "allow"},
		"secrets_in_reach":      {p.SecretsInReach, "", "unencrypted", "any", "off"},
		"plaintext_credentials": {p.PlaintextCredentials, "", "forbid", "allow"},
		"secrets_touched":       {p.SecretsTouched, "", "forbid", "allow"},
		"unknown_agents":        {p.UnknownAgents, "", "report", "off"},
	} {
		if !contains(v[1:], v[0]) {
			return Policy{}, fmt.Errorf("%s must be one of %s", k, strings.Join(v[2:], ", "))
		}
	}
	for _, f := range p.AllowedFamilies {
		if !knownFamily(f) {
			return Policy{}, fmt.Errorf("unknown agent family %q (rewrap-agentwatch agents --families lists them; custom ones start with %q)", f, CustomPrefix)
		}
	}
	for _, pp := range p.ProtectedPaths {
		if err := checkPattern(pp); err != nil {
			return Policy{}, err
		}
	}
	for f := range p.MinVersions {
		if !knownFamily(f) {
			return Policy{}, fmt.Errorf("min_versions: unknown agent family %q", f)
		}
	}
	return p, nil
}

// Severities, lowest first.
var Severities = []string{"low", "medium", "high", "critical"}

// SeverityAtLeast reports whether s is at or above min.
func SeverityAtLeast(s, min string) bool {
	return sevRank(s) >= sevRank(min)
}

func sevRank(s string) int {
	for i, x := range Severities {
		if x == s {
			return i
		}
	}
	return -1
}

// Check returns an agent's violations, most severe first.
func (p Policy) Check(a *Agent, host string) []Violation {
	var v []Violation
	add := func(rule, sev, msg string, args ...any) {
		v = append(v, Violation{Rule: rule, Severity: sev, Message: fmt.Sprintf(msg, args...)})
	}
	c := a.Capabilities
	if len(p.AllowedFamilies) > 0 && !contains(p.AllowedFamilies, a.Family) {
		add("allowed-families", "medium", "%s is not an allowed agent", a.Name)
	}
	if min := p.MinVersions[a.Family]; min != "" && a.Version != "" && versionLess(a.Version, min) {
		add("min-versions", "medium", "%s %s is older than %s", a.Name, a.Version, min)
	}
	if p.Bypass != "allow" && c.Bypass() {
		sev := "high"
		if len(a.Reach) > 0 {
			sev = "critical"
		}
		add("bypass", sev, "%s acts without asking and without a sandbox", a.Name)
	}
	switch p.SecretsInReach {
	case "", "unencrypted":
		n := 0
		for _, r := range a.Reach {
			if r.Unencrypted {
				n++
			}
		}
		if n > 0 {
			add("secrets-in-reach", "high", "%s can read %s", a.Name, countOf(n, "unencrypted key"))
		}
	case "any":
		if len(a.Reach) > 0 {
			add("secrets-in-reach", "high", "%s can read %s", a.Name, countOf(len(a.Reach), "key or credential file"))
		}
	}
	for _, fp := range p.ForbiddenPaths {
		hit := ""
		for _, r := range a.Reach {
			if denied(r.Path, []string{fp}, a.Home) {
				hit = r.Path
				break
			}
		}
		for _, d := range c.ExtraDirs {
			if hit == "" && denied(d, []string{fp}, a.Home) {
				hit = d
			}
		}
		if hit != "" {
			add("forbidden-paths", "high", "%s can reach %s, under forbidden path %s", a.Name, hit, fp)
		}
	}
	if p.AllowedMCP != nil {
		for _, s := range a.MCPServers {
			if !p.mcpAllowed(s) {
				add("allowed-mcp", "medium", "MCP server %s (%s) is not on the allowed list", s.Name, mcpTarget(s))
			}
		}
	}
	for _, h := range p.NoShellHosts {
		if globMatch(strings.ToLower(h), strings.ToLower(host)) && (c.Shell == "any" || c.Shell == "some") {
			add("no-shell-hosts", "high", "%s runs shell commands without asking on %s", a.Name, host)
		}
	}
	if p.PlaintextCredentials != "allow" && len(a.Credentials) > 0 {
		var keys []string
		for _, x := range a.Credentials {
			keys = append(keys, x.Key)
		}
		add("plaintext-credentials", "high", "%s has %s in plain text in its configuration: %s", a.Name, countOf(len(keys), "credential"), strings.Join(uniq(keys), ", "))
	}
	for _, pp := range p.ProtectedPaths {
		hit := ""
		for _, r := range a.Reach {
			if denied(r.Path, []string{pp}, a.Home) {
				hit = r.Path
				break
			}
		}
		for _, d := range c.ExtraDirs {
			if hit == "" && denied(d, []string{pp}, a.Home) {
				hit = d
			}
		}
		if hit != "" {
			add("protected-reach", "high", "%s can reach protected %s (%s)", a.Name, hit, pp)
		}
	}
	touched := map[string]bool{}
	for _, e := range a.Evidence {
		if pp := p.Protects(e.Path, a.Home); pp != "" && !touched[e.Path] {
			touched[e.Path] = true
			add("protected-touched", "critical", "%s's log shows it touching protected %s (%s, %s with %s)", a.Name, e.Path, pp, e.Action, e.Tool)
		}
	}
	if p.SecretsTouched != "allow" {
		// Keys and credentials only: other files in protected paths are
		// reported as protected-touched above.
		paths := map[string]bool{}
		for _, e := range a.Evidence {
			if !isProtectedKind(e.Kind) {
				paths[e.Path] = true
			}
		}
		if len(paths) > 0 {
			add("secrets-touched", "high", "%s's log shows it touching %s", a.Name, countOf(len(paths), "key or credential file"))
		}
	}
	if (p.RequireOwner == nil || *p.RequireOwner) && !a.Owner.Known {
		add("require-owner", "low", "%s on account %s has no known owner", a.Name, a.User)
	}
	sort.SliceStable(v, func(i, j int) bool { return sevRank(v[i].Severity) > sevRank(v[j].Severity) })
	return v
}

// mcpAllowed reports whether the allowed_mcp list allows a server.
//
// A local (stdio) server is checked against commands, a remote one against
// hosts. A launcher (npx, uvx, docker, node) runs whatever its arguments
// name, so it is allowed only by the package, image or script it runs
// ("@modelcontextprotocol/server-github", or "npx
// @modelcontextprotocol/server-github"): "npx" alone allows nothing. A
// server's name is chosen by whoever writes the config, so a name allows a
// server only when the policy lists no commands (for a local server) or no
// hosts (for a remote one) to check it against.
func (p Policy) mcpAllowed(s MCPServer) bool {
	m := p.AllowedMCP
	if m == nil {
		return true
	}
	if s.Host != "" || s.Transport == "http" || s.Transport == "sse" {
		if s.Host != "" && contains(m.Hosts, s.Host) {
			return true
		}
		return len(m.Hosts) == 0 && contains(m.Names, s.Name)
	}
	if s.Command != "" && s.Command != redacted {
		if isLauncher(s.Command) {
			if s.Package != "" && s.Package != redacted {
				for _, c := range m.Commands {
					if l, rest, ok := strings.Cut(c, " "); ok && isLauncher(l) {
						c = strings.TrimSpace(rest)
					}
					if c == s.Package || bareName(c) == bareName(s.Package) {
						return true
					}
				}
			}
		} else if contains(m.Commands, s.Command) {
			return true
		}
	}
	return len(m.Commands) == 0 && contains(m.Names, s.Name)
}

// bareName drops a version from a package (@playwright/mcp@latest,
// mcp-server-fetch==1.2) or a tag from an image (ghcr.io/x/y:1.0).
func bareName(pkg string) string {
	if i := strings.LastIndex(pkg, "@"); i > 0 {
		pkg = pkg[:i]
	}
	if i := strings.Index(pkg, "=="); i > 0 {
		pkg = pkg[:i]
	}
	if i := strings.LastIndex(pkg, ":"); i > strings.LastIndex(pkg, "/") {
		pkg = pkg[:i]
	}
	return pkg
}

// mcpTarget names what a server runs or reaches, for messages.
func mcpTarget(s MCPServer) string {
	switch {
	case s.Command != "" && s.Package != "":
		return s.Command + " " + s.Package
	case s.Command != "":
		return s.Command
	}
	return s.Host
}

func countOf(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	if strings.HasSuffix(what, "key or credential file") {
		return fmt.Sprintf("%d keys or credential files", n)
	}
	return fmt.Sprintf("%d %ss", n, what)
}

// CheckMCP returns the violations of an MCP configuration found outside
// the known agents' folders: plain-text credentials and servers not on the
// allowed list.
func (p Policy) CheckMCP(c MCPConfig) []Violation {
	var v []Violation
	if p.AllowedMCP != nil {
		for _, s := range c.Servers {
			if !p.mcpAllowed(s) {
				v = append(v, Violation{Rule: "allowed-mcp", Severity: "medium", Message: fmt.Sprintf("MCP server %s (%s) in %s is not on the allowed list", s.Name, mcpTarget(s), c.Path)})
			}
		}
	}
	if p.PlaintextCredentials != "allow" && len(c.Credentials) > 0 {
		var keys []string
		for _, x := range c.Credentials {
			keys = append(keys, x.Key)
		}
		v = append(v, Violation{Rule: "plaintext-credentials", Severity: "high", Message: fmt.Sprintf("%s has %s in plain text: %s", c.Path, countOf(len(keys), "credential"), strings.Join(uniq(keys), ", "))})
	}
	sort.SliceStable(v, func(i, j int) bool { return sevRank(v[i].Severity) > sevRank(v[j].Severity) })
	return v
}

// CheckUnknown returns the violations of a process that looks like an AI
// agent agentwatch does not recognize.
func (p Policy) CheckUnknown(u UnknownAgent) []Violation {
	if p.UnknownAgents == "off" {
		return nil
	}
	base := strings.ToLower(strings.TrimSuffix(filepath.Base(strings.ReplaceAll(u.Exe, `\`, "/")), ".exe"))
	for _, x := range p.IgnoreUnknown {
		if strings.EqualFold(x, base) {
			return nil
		}
	}
	return []Violation{{Rule: "unknown-agents", Severity: "low", Message: fmt.Sprintf("%s (pid %d, account %s) looks like an AI agent agentwatch does not recognize (%s): describe it in a families file, or ignore it in the policy", base, u.PID, u.User, strings.Join(u.Signals, ", "))}}
}

// Protects returns the protected-path pattern that covers path, or "".
//
// Matching ignores case: on macOS and Windows /SRV/KEYS/ca.key is the same
// file as /srv/keys/ca.key, and a protected path errs towards alerting.
//
// A protected folder itself counts too (/srv/keys for /srv/keys/**): an
// agent that archives or copies it whole takes everything inside.
func (p Policy) Protects(path, home string) string {
	lp, lh := strings.ToLower(path), strings.ToLower(home)
	for _, pp := range p.ProtectedPaths {
		lpp := strings.ToLower(pp)
		if denied(lp, []string{lpp}, lh) || denied(strings.TrimSuffix(lp, "/")+"/\x00", []string{lpp}, lh) {
			return pp
		}
	}
	return ""
}

// Event is one time an agent's own log shows it touching a key or
// credential file, sent as soon as rewrap-agent sees it (alert_interval),
// between full reports.
type Event struct {
	Host   string `json:"host"`
	User   string `json:"user"`
	Home   string `json:"home,omitempty"`
	Family string `json:"family"`
	Agent  string `json:"agent"`
	Evidence
}

// CheckEvent returns the violation an event is, if any: touching a
// protected path is critical; touching any other key or credential file is
// high when secrets_touched forbids it.
func (p Policy) CheckEvent(e Event) *Violation {
	if pp := p.Protects(e.Path, e.Home); pp != "" {
		return &Violation{Rule: "protected-touched", Severity: "critical", Message: fmt.Sprintf("%s on %s (account %s) touched protected %s (%s, %s with %s)", e.Agent, e.Host, e.User, e.Path, pp, e.Action, e.Tool)}
	}
	if isProtectedKind(e.Kind) {
		return nil // an ordinary file, sent while its path was protected; it no longer is
	}
	if p.SecretsTouched != "allow" {
		return &Violation{Rule: "secrets-touched", Severity: "high", Message: fmt.Sprintf("%s on %s (account %s) touched %s (%s, %s with %s)", e.Agent, e.Host, e.User, e.Path, e.Kind, e.Action, e.Tool)}
	}
	return nil
}

// ParseStoredPolicy parses a policy saved earlier. Protected paths that
// this version refuses are left out, each named in Dropped, so the rest of
// the policy still applies; anything else wrong is an error, as in
// ParsePolicy.
func ParseStoredPolicy(b []byte, name string) (Policy, error) {
	p, err := ParsePolicy(b, name)
	if err == nil {
		return p, nil
	}
	var raw map[string]json.RawMessage
	if json.Unmarshal(b, &raw) != nil {
		return Policy{}, err
	}
	var paths []string
	if json.Unmarshal(raw["protected_paths"], &paths) != nil || len(paths) == 0 {
		return Policy{}, err
	}
	var kept, dropped []string
	for _, pp := range paths {
		if checkPattern(pp) != nil {
			dropped = append(dropped, pp)
		} else {
			kept = append(kept, pp)
		}
	}
	if len(dropped) == 0 {
		return Policy{}, err
	}
	kb, _ := json.Marshal(kept)
	raw["protected_paths"] = kb
	nb, _ := json.Marshal(raw)
	p, err2 := ParsePolicy(nb, name)
	if err2 != nil {
		return Policy{}, err
	}
	p.Dropped = dropped
	return p, nil
}
