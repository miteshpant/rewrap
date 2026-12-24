// SPDX-License-Identifier: FSL-1.1-ALv2

package agentwatch

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestSweep(t *testing.T) {
	h := t.TempDir()
	// Known agents, so their project files have somewhere to go.
	write(t, filepath.Join(h, ".claude", "settings.json"), `{}`)
	write(t, filepath.Join(h, ".cursor", "mcp.json"), `{"mcpServers":{}}`)
	// Project-scoped files in repositories.
	repo := filepath.Join(h, "src", "payments")
	write(t, filepath.Join(repo, ".mcp.json"), `{"mcpServers":{"db":{"command":"pg-mcp","env":{"DATABASE_URL":"postgres://app:`+secret+`@db/prod"}}}}`)
	write(t, filepath.Join(repo, ".cursor", "mcp.json"), `{"mcpServers":{"sentry":{"url":"https://mcp.sentry.dev/sse"}}}`)
	// A tool agentwatch does not know.
	write(t, filepath.Join(h, ".acme", "acme-mcp.json"), `{"mcpServers":{"jira":{"command":"jira-mcp","env":{"JIRA_API_TOKEN":"`+secret+`"}}}}`)
	// VS Code's "servers" shape, in a repository, with no Copilot installed: listed on its own.
	write(t, filepath.Join(h, "src", "web", ".vscode", "mcp.json"), `{"servers":{"playwright":{"command":"npx"}}}`)
	// Skipped: dependencies, files that are not MCP configurations.
	write(t, filepath.Join(h, "src", "payments", "node_modules", "pkg", ".mcp.json"), `{"mcpServers":{"vendored":{"command":"x"}}}`)
	write(t, filepath.Join(h, "notes", "mcp.json"), `{"not":"mcp"}`)
	write(t, filepath.Join(h, "src", "app", "package.json"), `{"mcpServers":{"no":{"command":"x"}}}`)

	r := scan(t, "linux", []Home{{User: "ana", Path: h}}, nil)
	got := byFamily(r, "ana")
	names := func(ss []MCPServer) string {
		var s []string
		for _, x := range ss {
			s = append(s, x.Name+"@"+filepath.Base(x.Scope))
		}
		return strings.Join(s, " ")
	}
	if n := names(got["claude-code"].MCPServers); n != "db@payments" {
		t.Errorf("claude-code: %q (a repository's .mcp.json is Claude Code's)", n)
	}
	if n := names(got["cursor"].MCPServers); n != "sentry@payments" {
		t.Errorf("cursor: %q", n)
	}
	if k := got["claude-code"].Credentials; len(k) != 1 || k[0].Key != "DATABASE_URL" {
		t.Errorf("claude-code credentials %+v", k)
	}
	var loose []string
	for _, c := range r.MCPConfigs {
		loose = append(loose, strings.TrimPrefix(filepath.ToSlash(c.Path), filepath.ToSlash(h))+":"+names(c.Servers))
	}
	if g := strings.Join(loose, " "); g != "/.acme/acme-mcp.json:jira@.acme /src/web/.vscode/mcp.json:playwright@web" {
		t.Errorf("found outside known agents: %s", g)
	}
	for _, c := range r.MCPConfigs {
		if strings.HasSuffix(c.Path, "acme-mcp.json") && (len(c.Credentials) != 1 || rules(c.Violations) != "plaintext-credentials:high") {
			t.Errorf("acme: %+v", c)
		}
	}
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), secret) || strings.Contains(string(b), "vendored") {
		t.Fatal("a secret, or a dependency's file, reached the report")
	}
	// Turned off.
	r2, _ := Scan(Options{GOOS: "linux", Homes: []Home{{User: "ana", Path: h}}, NoProcesses: true, NoSweep: true})
	if len(r2.MCPConfigs) != 0 || len(byFamily(r2, "ana")["claude-code"].MCPServers) != 0 {
		t.Error("NoSweep still swept")
	}
}

func TestMCPFileNames(t *testing.T) {
	for name, want := range map[string]bool{
		"mcp.json": true, ".mcp.json": true, "mcp_config.json": true, "acme-mcp.json": true, "claude_desktop_config.json": true, "MCP.json": true,
		"package.json": false, "mcp.yaml": false, "settings.json": false, "mcpserver.json": false,
	} {
		if mcpFileName.MatchString(name) != want {
			t.Errorf("%s: want %v", name, want)
		}
	}
}

func TestCheckMCPAllowList(t *testing.T) {
	p, _ := ParsePolicy([]byte(`{"allowed_mcp":{"names":["github"]}}`), "x")
	v := p.CheckMCP(MCPConfig{Path: "/h/.mcp.json", Servers: []MCPServer{{Name: "github", Command: "npx"}, {Name: "db", Command: "pg-mcp"}}})
	if rules(v) != "allowed-mcp:medium" || !strings.Contains(v[0].Message, "db (pg-mcp)") {
		t.Errorf("%+v", v)
	}
}
