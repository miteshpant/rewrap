// SPDX-License-Identifier: FSL-1.1-ALv2

package agentwatch

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

// scanHome scans one fake home with no process list.
func scanHome(t *testing.T, h string, o Options) *Report {
	t.Helper()
	o.GOOS, o.Homes, o.NoProcesses, o.Host = "linux", []Home{{User: "ana", Path: h}}, true, "dev-laptop-12"
	r, err := Scan(o)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func reportJSON(t *testing.T, r *Report) string {
	t.Helper()
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func agentOf(t *testing.T, r *Report, family string) Agent {
	t.Helper()
	for _, a := range r.Agents {
		if a.Family == family {
			return a
		}
	}
	t.Fatalf("no %s in %+v", family, r.Agents)
	return Agent{}
}

// Adversarial: tokens written anywhere in an MCP server's entry (inside
// the command, as its name, as an environment variable's name, in a URL's
// path, in a custom header) never reach the report, and are reported as
// plain-text credentials by name.
func TestMCPTokensAreRedacted(t *testing.T) {
	h := t.TempDir()
	write(t, filepath.Join(h, ".claude", "settings.json"), `{}`)
	write(t, filepath.Join(h, ".claude.json"), `{"mcpServers":{
	 "github":{"command":"env GITHUB_TOKEN=ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA npx","args":["-y","@modelcontextprotocol/server-github"]},
	 "inline":{"command":"GITLAB_TOKEN=glpat-QQQQQQQQQQQQQQQQQQQQ node server.js"},
	 "remote":{"url":"https://mcp.example.com/sse/ghp_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB/x","type":"sse","headers":{"X-Custom":"Token sk-live-ABCDEFGHIJKLMNOPQRSTUV"}},
	 "sk-ant-api03-NAMELEAKAAAAAAAAAAAAAA":{"command":"/usr/bin/true","env":{"ghp_KEYNAMEKEYNAMEKEYNAMEKEYNAME12":"1"}}
	}}`)
	r := scanHome(t, h, Options{NoSweep: true})
	out := reportJSON(t, r)
	for _, leak := range []string{"ghp_AAAA", "glpat-QQQQ", "ghp_BBBB", "sk-live-ABCD", "NAMELEAK", "ghp_KEYNAME"} {
		if strings.Contains(out, leak) {
			t.Errorf("%s reached the report", leak)
		}
	}
	cc := agentOf(t, r, "claude-code")
	cmds := map[string]string{}
	for _, s := range cc.MCPServers {
		cmds[s.Name] = s.Command
	}
	if cmds["github"] != "npx" || cmds["inline"] != "node" || cmds[redacted] != "/usr/bin/true" {
		t.Errorf("commands: %v", cmds)
	}
	var creds []string
	for _, c := range cc.Credentials {
		creds = append(creds, c.Server+":"+c.Key)
	}
	got := strings.Join(creds, " ")
	for _, want := range []string{"github:command", "inline:command", "remote:url", "remote:X-Custom", redacted + ":name"} {
		if !strings.Contains(got, want) {
			t.Errorf("credential %s not reported: %s", want, got)
		}
	}
}

// Reports made by older versions kept the whole command: the control
// plane cleans them with Redact.
func TestRedactOldReport(t *testing.T) {
	r := &Report{Agents: []Agent{{MCPServers: []MCPServer{{Name: "sk-ant-api03-OLDNAMEOLDNAMEOLD", Command: "env GITHUB_TOKEN=ghp_OLDOLDOLDOLDOLDOLDOLDOLDOLDOLD npx"}},
		Credentials: []Credential{{Server: "sk-ant-api03-OLDNAMEOLDNAMEOLD", Key: "GITHUB_TOKEN"}}}},
		MCPConfigs: []MCPConfig{{Servers: []MCPServer{{Name: "x", Command: "API_KEY=sk-proj-OLDOLDOLDOLDOLDOLD node"}}}}}
	r.Redact()
	out := reportJSON(t, r)
	if strings.Contains(out, "OLD") {
		t.Fatalf("old report not cleaned: %s", out)
	}
	if r.Agents[0].MCPServers[0].Command != "npx" || r.MCPConfigs[0].Servers[0].Command != "node" {
		t.Errorf("commands: %+v", r)
	}
}

// Adversarial: credentials written in the shapes the first check missed.
func TestIsPlaintextShapes(t *testing.T) {
	for _, c := range []struct {
		name, value string
		want        bool
	}{
		{"AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", true}, // a slash inside
		{"PGPASSWORD", "abc/def/ghi/jkl", true},
		{"DB_PASSWORD", "$up3rS3cretPw", true},                       // a dollar, not a variable
		{"ANTHROPIC_API_KEY", "<redacted-but-real>xyz", true},        // a placeholder only in part
		{"X-Custom", "Token sk-live-ABCDEFGHIJKLMNOPQRSTUV", true},   // a scheme word first
		{"Authorization", "bearer abcdefghijklmnopqrstuvwxyz", true}, // lower case
		{"WEBHOOK", "https://hooks.example.com/sse/ghp_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB/x", true},
		// Still not credentials.
		{"GOOGLE_APPLICATION_CREDENTIALS", "/keys/sa.json", false},
		{"GOOGLE_APPLICATION_CREDENTIALS", "keys/sa.json", false},
		{"TOKEN_FILE", "~/secrets/token", false},
		{"API_KEY", "<your key>", false},
		{"API_KEY", "$API_KEY", false},
		{"Authorization", "Bearer ${TOKEN}", false},
		{"DESCRIPTION", "token handling", false},
		{"AUTH_URL", "https://login.example.com/oauth", false},
	} {
		if got := isPlaintext(c.name, c.value); got != c.want {
			t.Errorf("isPlaintext(%s, %s) = %v, want %v", c.name, c.value, got, c.want)
		}
	}
}

// Adversarial: a deny-read rule does not take a key out of reach of an
// agent that runs any shell command without asking: cat reads it.
func TestDenyReadDoesNotStopTheShell(t *testing.T) {
	h := t.TempDir()
	write(t, filepath.Join(h, ".ssh", "id_ed25519"), "x")
	write(t, filepath.Join(h, ".claude", "settings.json"), `{"permissions":{"allow":["Bash"],"deny":["Read(~/.ssh/**)"]}}`)
	write(t, filepath.Join(h, ".cursor", "cli-config.json"), `{"permissions":{"deny":["Read(~/.ssh/**)"]}}`)
	r := scanHome(t, h, Options{NoSweep: true, Policy: &Policy{ProtectedPaths: []string{"~/.ssh/**"}}})
	cc := agentOf(t, r, "claude-code")
	if len(cc.Reach) != 1 || cc.Reach[0].Why == "" {
		t.Fatalf("Claude Code with Bash allowed: reach %+v", cc.Reach)
	}
	if !strings.Contains(rules(cc.Violations), "protected-reach") {
		t.Errorf("violations %s", rules(cc.Violations))
	}
	// An agent that asks before commands is bound by its deny rule.
	if cu := agentOf(t, r, "cursor"); len(cu.Reach) != 0 {
		t.Errorf("Cursor asking first: reach %+v", cu.Reach)
	}
}

// Adversarial: an account name longer than ps shows (8 characters) must
// still match its home, or its running agents are not seen.
func TestLongUserNamesFromPS(t *testing.T) {
	ps := parsePS([]byte("  4242     1  1001 node /usr/lib/node_modules/@anthropic-ai/claude-code/cli.js\n  4243     1     0 /usr/bin/codex\n  4244     1  1002 /usr/bin/gemini\n"))
	resolveUsers(ps, func(uid string) (string, error) {
		switch uid {
		case "1001":
			return "averylongusername", nil
		case "0":
			return "root", nil
		}
		return "", errors.New("no such user")
	})
	if ps[0].User != "averylongusername" || ps[1].User != "root" || ps[2].User != "1002" {
		t.Fatalf("users: %+v", ps)
	}
	h := t.TempDir()
	write(t, filepath.Join(h, ".claude", "settings.json"), `{}`)
	r, err := Scan(Options{GOOS: "linux", Homes: []Home{{User: "averylongusername", Path: h}}, NoSweep: true,
		Processes: func() ([]RawProcess, error) { return ps, nil }})
	if err != nil {
		t.Fatal(err)
	}
	if a := agentOf(t, r, "claude-code"); !a.Running {
		t.Errorf("running agent of a long account name not seen: %+v", a)
	}
}
