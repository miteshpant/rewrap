// SPDX-License-Identifier: FSL-1.1-ALv2

package agentwatch

import (
	"path/filepath"
	"strings"
	"testing"
)

func rules(v []Violation) string {
	var s []string
	for _, x := range v {
		s = append(s, x.Rule+":"+x.Severity)
	}
	return strings.Join(s, " ")
}

func TestBaseline(t *testing.T) {
	h := t.TempDir()
	write(t, filepath.Join(h, ".ssh", "id_rsa"), "x")
	write(t, filepath.Join(h, ".claude", "settings.json"), `{"permissions":{"defaultMode":"bypassPermissions"},"env":{"OPENAI_API_KEY":"`+secret+`"}}`)
	write(t, filepath.Join(h, ".gemini", "settings.json"), `{}`)
	key := filepath.Join(h, "deploy", "site.key")
	r := scan(t, "linux", []Home{{User: "ana", Path: h}}, nil)
	r2, err := Scan(Options{GOOS: "linux", Homes: []Home{{User: "ana", Path: h}}, NoProcesses: true, Host: "dev",
		Secrets: []Secret{{Path: key, Kind: "private key", Unencrypted: true, Source: "scan"}},
		People:  []Person{{User: "ana", Email: "ana@example.com"}}})
	if err != nil {
		t.Fatal(err)
	}
	if r2.Policy != "baseline" {
		t.Errorf("policy %q", r2.Policy)
	}
	got := byFamily(r2, "ana")
	if g := rules(got["claude-code"].Violations); g != "bypass:critical secrets-in-reach:high plaintext-credentials:high" {
		t.Errorf("claude-code: %s", g)
	}
	// Gemini asks first and has no credentials, but can read the unencrypted key.
	if g := rules(got["gemini-cli"].Violations); g != "secrets-in-reach:high" {
		t.Errorf("gemini: %s", g)
	}
	// Unowned without a people file.
	if g := rules(byFamily(r, "ana")["gemini-cli"].Violations); g != "require-owner:low" {
		t.Errorf("gemini without people: %s (the SSH key is found by name: its encryption is unknown)", g)
	}
	for _, v := range got["claude-code"].Violations {
		if strings.Contains(v.Message, secret) {
			t.Fatal("a credential's value in a violation")
		}
	}
}

func TestCustomPolicy(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "policy.json")
	write(t, p, `{"name":"engineering",
	  "allowed_families":["claude-code","vscode-copilot"],
	  "min_versions":{"vscode-copilot":"0.32.0"},
	  "secrets_in_reach":"any",
	  "forbidden_paths":["/srv/keys/**"],
	  "allowed_mcp":{"names":["github"],"hosts":["mcp.linear.app"]},
	  "no_shell_hosts":["build-*"],
	  "plaintext_credentials":"allow",
	  "require_owner":false}`)
	pol, err := LoadPolicy(p)
	if err != nil {
		t.Fatal(err)
	}
	a := &Agent{Family: "vscode-copilot", Name: "VS Code", Version: "0.31.2", Home: "/home/ana",
		Capabilities: Capabilities{Approval: "ask", Shell: "some", ExtraDirs: []string{"/srv/keys/prod"}},
		MCPServers:   []MCPServer{{Name: "github", Command: "npx"}, {Name: "playwright", Command: "npx"}, {Name: "linear", Host: "mcp.linear.app"}},
		Reach:        []Reach{{Secret: Secret{Path: "/home/ana/.aws/credentials"}}},
		Credentials:  []Credential{{Key: "X"}}}
	want := "min-versions:medium secrets-in-reach:high forbidden-paths:high allowed-mcp:medium no-shell-hosts:high"
	got := pol.Check(a, "build-07")
	// Most severe first, stable among equals.
	if g := rules(got); g != "secrets-in-reach:high forbidden-paths:high no-shell-hosts:high min-versions:medium allowed-mcp:medium" {
		t.Errorf("got %s\n(want the set %s)", g, want)
	}
	a.Family = "cursor"
	if g := rules(pol.Check(a, "dev-1")); !strings.Contains(g, "allowed-families:medium") || strings.Contains(g, "no-shell") {
		t.Errorf("cursor on dev-1: %s", g)
	}
}

func TestLoadPolicyRefusesMistakes(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "p.json")
	for _, bad := range []string{
		`{"bypas":"allow"}`,                 // typo: unknown field
		`{"bypass":"sometimes"}`,            // bad value
		`{"allowed_families":["copilot"]}`,  // unknown family
		`{"secrets_in_reach":"everything"}`, // bad value
	} {
		write(t, p, bad)
		if _, err := LoadPolicy(p); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if !SeverityAtLeast("critical", "high") || SeverityAtLeast("low", "medium") {
		t.Error("SeverityAtLeast")
	}
}
