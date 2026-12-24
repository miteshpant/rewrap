// SPDX-License-Identifier: FSL-1.1-ALv2

package agentwatch

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// secret is planted in arguments, environment values and URLs: it must
// never appear in a report.
const secret = "sk-SECRET-do-not-keep-0123456789"

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// home builds a user's home with every family's configuration, in the
// layout of goos.
func home(t *testing.T, goos string) string {
	t.Helper()
	h := t.TempDir()
	support := map[string]string{"darwin": "Library/Application Support", "linux": ".config", "windows": "AppData/Roaming"}[goos]
	write(t, filepath.Join(h, ".claude", "settings.json"), `{"permissions":{"allow":["Bash(npm test)"]},"futureField":{"x":1}}`)
	write(t, filepath.Join(h, ".claude.json"), `{"mcpServers":{"github":{"command":"npx","args":["-y","@modelcontextprotocol/server-github"],"env":{"GITHUB_TOKEN":"`+secret+`"}}},
	  "projects":{"/work/payments":{"mcpServers":{"db":{"type":"http","url":"https://user:`+secret+`@mcp.internal.example:8443/sql?token=`+secret+`"}}}}}`)
	write(t, filepath.Join(h, filepath.FromSlash(support), "Claude", "claude_desktop_config.json"), `{"mcpServers":{"files":{"command":"/usr/local/bin/mcp-files","args":["/Users/me"]}}}`)
	write(t, filepath.Join(h, ".cursor", "mcp.json"), `{"mcpServers":{"linear":{"url":"https://mcp.linear.app/sse?key=`+secret+`","type":"sse"}}}`)
	os.MkdirAll(filepath.Join(h, ".vscode", "extensions", "github.copilot-chat-0.29.0"), 0o700)
	os.MkdirAll(filepath.Join(h, ".vscode", "extensions", "github.copilot-chat-0.31.2"), 0o700)
	write(t, filepath.Join(h, filepath.FromSlash(support), "Code", "User", "mcp.json"), `{
	  // VS Code allows comments
	  "servers": {
	    "playwright": {"command": "npx", "args": ["@playwright/mcp@latest"],},
	  },
	}`)
	write(t, filepath.Join(h, filepath.FromSlash(support), "Code", "User", "settings.json"), `{"editor.fontSize": 14, /* comment */ "mcp": {"servers": {"fetch": {"command": "uvx", "args": ["mcp-server-fetch"]}}}}`)
	write(t, filepath.Join(h, ".codex", "config.toml"), `model = "o4-mini"
approval_policy = "never"

[mcp_servers.docs]
command = "npx"
args = ["-y", "docs-mcp"]
env = { "DOCS_API_KEY" = "`+secret+`", REGION = "eu" }

[mcp_servers.jira]
url = "https://jira-mcp.example.com/mcp?apikey=`+secret+`"

[mcp_servers.jira.env]
JIRA_TOKEN = "`+secret+`"

[mcp_servers."team.wiki"]
command = "wiki-mcp"
`)
	write(t, filepath.Join(h, ".gemini", "settings.json"), `{"mcpServers":{"bq":{"command":"bq-mcp","env":{"GOOGLE_APPLICATION_CREDENTIALS":"/keys/sa.json"}}}}`)
	write(t, filepath.Join(h, ".codeium", "windsurf", "mcp_config.json"), `{"mcpServers":{"slack":{"serverUrl":"https://slack-mcp.example.com/mcp"}}}`)
	write(t, filepath.Join(h, ".aider.conf.yml"), "model: sonnet\nopenai-api-key: "+secret+"\n")
	write(t, filepath.Join(h, ".continue", "config.yaml"), "name: local\n")
	return h
}

func scan(t *testing.T, goos string, homes []Home, procs []RawProcess) *Report {
	t.Helper()
	r, err := Scan(Options{GOOS: goos, Homes: homes, Host: "dev-laptop-12", Now: func() time.Time { return time.Unix(0, 0) },
		Processes: func() ([]RawProcess, error) { return procs, nil }})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), secret) || strings.Contains(string(b), "do-not-keep") {
		t.Fatalf("a secret reached the report:\n%s", b)
	}
	return r
}

func byFamily(r *Report, usr string) map[string]Agent {
	out := map[string]Agent{}
	for _, a := range r.Agents {
		if a.User == usr {
			out[a.Family] = a
		}
	}
	return out
}

func TestEveryFamilyOnEveryOS(t *testing.T) {
	for _, goos := range []string{"darwin", "linux", "windows"} {
		t.Run(goos, func(t *testing.T) {
			h := home(t, goos)
			r := scan(t, goos, []Home{{User: "ana", Path: h}}, nil)
			got := byFamily(r, "ana")
			for _, f := range Families {
				if f.ID == "claude-desktop" || f.ID == "cursor" || f.ID == "windsurf" {
					// present by config in every layout
				}
				a, ok := got[f.ID]
				if !ok {
					t.Errorf("%s not found", f.ID)
					continue
				}
				if !a.Installed || a.Running || len(a.Configs) == 0 {
					t.Errorf("%s: installed %v, running %v, configs %v", f.ID, a.Installed, a.Running, a.Configs)
				}
			}
			if v := got["vscode-copilot"].Version; v != "0.31.2" {
				t.Errorf("Copilot version %q, want the newest folder, 0.31.2", v)
			}
		})
	}
}

func TestMCPServers(t *testing.T) {
	h := home(t, "darwin")
	got := byFamily(scan(t, "darwin", []Home{{User: "ana", Path: h}}, nil), "ana")
	find := func(family, name string) MCPServer {
		t.Helper()
		for _, s := range got[family].MCPServers {
			if s.Name == name {
				return s
			}
		}
		t.Fatalf("%s: no MCP server %q in %+v", family, name, got[family].MCPServers)
		return MCPServer{}
	}
	gh := find("claude-code", "github")
	if gh.Transport != "stdio" || gh.Command != "npx" || gh.ArgsCount != 2 || len(gh.EnvKeys) != 1 || gh.EnvKeys[0] != "GITHUB_TOKEN" || gh.Scope != "" {
		t.Errorf("github: %+v", gh)
	}
	db := find("claude-code", "db")
	if db.Transport != "http" || db.Host != "mcp.internal.example:8443" || db.Scope != "/work/payments" {
		t.Errorf("project server: %+v", db)
	}
	if s := find("cursor", "linear"); s.Transport != "sse" || s.Host != "mcp.linear.app" {
		t.Errorf("cursor: %+v", s)
	}
	find("vscode-copilot", "playwright") // from JSONC with comments and trailing commas
	find("vscode-copilot", "fetch")      // from settings.json
	docs := find("codex", "docs")
	if docs.Command != "npx" || strings.Join(docs.EnvKeys, ",") != "DOCS_API_KEY,REGION" {
		t.Errorf("codex docs: %+v", docs)
	}
	jira := find("codex", "jira")
	if jira.Transport != "http" || jira.Host != "jira-mcp.example.com" || strings.Join(jira.EnvKeys, ",") != "JIRA_TOKEN" {
		t.Errorf("codex jira: %+v", jira)
	}
	if s := find("codex", "team.wiki"); s.Command != "wiki-mcp" {
		t.Errorf("codex quoted name: %+v", s)
	}
	if s := find("gemini-cli", "bq"); s.Command != "bq-mcp" {
		t.Errorf("gemini: %+v", s)
	}
	if s := find("windsurf", "slack"); s.Host != "slack-mcp.example.com" {
		t.Errorf("windsurf: %+v", s)
	}
	find("claude-desktop", "files")
}

func TestRunningProcesses(t *testing.T) {
	ana, bob := home(t, "darwin"), t.TempDir()
	procs := []RawProcess{
		{PID: 501, User: "ana", Exe: "node", Cmdline: "node /opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js --api-key " + secret},
		{PID: 610, User: "ana", Exe: "/Applications/Cursor.app/Contents/MacOS/Cursor", Cmdline: "/Applications/Cursor.app/Contents/MacOS/Cursor --token=" + secret},
		{PID: 611, User: "ana", Exe: "/Applications/Claude.app/Contents/MacOS/Claude", Cmdline: "/Applications/Claude.app/Contents/MacOS/Claude"},
		{PID: 700, User: "bob", Exe: "/usr/local/bin/codex", Cmdline: "/usr/local/bin/codex exec fix the build"},
		{PID: 701, User: "bob", Exe: "/usr/share/code/code", Cmdline: "/usr/share/code/code ."}, // no Copilot agent extension for bob
		{PID: 800, User: "ana", Exe: "/bin/zsh", Cmdline: "/bin/zsh -l"},
		{PID: 900, User: "carol", Exe: "/usr/local/bin/codex", Cmdline: "/usr/local/bin/codex"}, // home not read: not reported
	}
	r := scan(t, "darwin", []Home{{User: "ana", Path: ana}, {User: "bob", Path: bob}}, procs)
	a := byFamily(r, "ana")
	if !a["claude-code"].Running || a["claude-code"].Processes[0].Exe != "node" {
		t.Errorf("Claude Code: %+v", a["claude-code"])
	}
	if !a["cursor"].Running || !a["claude-desktop"].Running {
		t.Errorf("Cursor %v, Claude Desktop %v", a["cursor"].Running, a["claude-desktop"].Running)
	}
	b := byFamily(r, "bob")
	if c := b["codex"]; !c.Running || c.Installed || c.Home != bob {
		t.Errorf("bob's Codex (running, not configured): %+v", c)
	}
	if _, ok := b["vscode-copilot"]; ok {
		t.Error("VS Code without Copilot's agent extension counted as an agent")
	}
	if len(r.Agents) != len(Families)+1 {
		t.Errorf("%d agents, want every family for ana and Codex for bob", len(r.Agents))
	}
}

func TestBadConfigIsANoteNotAFailure(t *testing.T) {
	h := t.TempDir()
	write(t, filepath.Join(h, ".cursor", "mcp.json"), `{"mcpServers": [this is not json`)
	write(t, filepath.Join(h, ".gemini", "settings.json"), `{"mcpServers": ["a", "list"]}`)
	got := byFamily(scan(t, "linux", []Home{{User: "ana", Path: h}}, nil), "ana")
	if c := got["cursor"]; !c.Installed || len(c.Notes) == 0 || !strings.Contains(c.Notes[0], "not valid JSON") {
		t.Errorf("cursor: %+v", c)
	}
	if g := got["gemini-cli"]; len(g.Notes) == 0 {
		t.Errorf("gemini: %+v", g)
	}
}

func TestNothingInstalled(t *testing.T) {
	r := scan(t, "linux", []Home{{User: "ana", Path: t.TempDir()}}, nil)
	if len(r.Agents) != 0 || r.Agents == nil {
		t.Errorf("agents: %#v", r.Agents)
	}
}

func TestProcessListFailureIsANote(t *testing.T) {
	r, err := Scan(Options{GOOS: "linux", Homes: []Home{{User: "ana", Path: t.TempDir()}},
		Processes: func() ([]RawProcess, error) { return nil, os.ErrPermission }})
	if err != nil || len(r.Notes) != 1 {
		t.Fatalf("%v %v", err, r.Notes)
	}
}

func TestParsePS(t *testing.T) {
	out := "  501 1 ana /Applications/Cursor.app/Contents/MacOS/Cursor --flag " + secret + "\n" +
		"  502 1 ana node /x/@anthropic-ai/claude-code/cli.js\n" +
		"bad line\n"
	ps := parsePS([]byte(out))
	if len(ps) != 2 || ps[0].Exe != "/Applications/Cursor.app/Contents/MacOS/Cursor" || ps[1].Exe != "node" || ps[0].PID != 501 {
		t.Fatalf("%+v", ps)
	}
	if id := matchProcess(ps[1].Exe, ps[1].Cmdline); id != "claude-code" {
		t.Errorf("claude code matched %q", id)
	}
}

func TestParseTasklist(t *testing.T) {
	out := `"Cursor.exe","4242","Console","1","250,000 K","Running","CORP\ana","0:01:02","Cursor"` + "\n" +
		`"claude.exe","4300","Console","1","90,000 K","Running","CORP\ana","0:00:10","N/A"` + "\n"
	ps := parseTasklist([]byte(out))
	if len(ps) != 2 || ps[0].User != "ana" || ps[0].PID != 4242 {
		t.Fatalf("%+v", ps)
	}
	if matchProcess(ps[0].Exe, ps[0].Cmdline) != "cursor" || matchProcess(ps[1].Exe, ps[1].Cmdline) != "claude-code" {
		t.Error("Windows processes not matched")
	}
}

func TestHelpers(t *testing.T) {
	if !versionLess("0.9.1", "0.31.2") || versionLess("1.2.0", "1.10") == false || versionLess("2.0", "1.9") {
		t.Error("versionLess")
	}
	if h := urlHost("https://u:p@h.example:8443/x?k=v"); h != "h.example:8443" {
		t.Errorf("urlHost %q", h)
	}
	if urlHost("not a url") != "" {
		t.Error("urlHost of a non-URL")
	}
	var v map[string]any
	if err := json.Unmarshal(jsonc([]byte("{\n// c\n\"a\": \"http://x//y\", /* b */ \"b\": [1,2,],\n}")), &v); err != nil || v["a"] != "http://x//y" {
		t.Errorf("jsonc: %v %v", err, v)
	}
}
