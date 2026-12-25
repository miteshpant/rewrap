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

func scanJSON(t *testing.T, dir, host string, findings string) string {
	t.Helper()
	p := filepath.Join(dir, "scan.json")
	write(t, p, `{"tool":"rewrap","host":"`+host+`","findings":[`+findings+`]}`)
	return p
}

func finding(loc, format string, unencrypted bool) string {
	labels := ""
	if unencrypted {
		labels = `,"labels":{"key_unencrypted":"yes"}`
	}
	return `{"location":` + quote(loc) + `,"format":"` + format + `"` + labels + `}`
}

func quote(s string) string { return `"` + strings.ReplaceAll(s, `\`, `\\`) + `"` }

func TestReach(t *testing.T) {
	root := t.TempDir()
	h := filepath.Join(root, "home", "ana")
	srv := filepath.Join(root, "srv", "keys")
	os.MkdirAll(srv, 0o700)
	// Well-known credential files: found by name.
	write(t, filepath.Join(h, ".ssh", "id_ed25519"), "not read")
	write(t, filepath.Join(h, ".aws", "credentials"), "not read")
	// Claude Code: edits without asking, told not to read ~/.ssh, given
	// /srv/keys. (In bypass, the deny rule would not keep ~/.ssh out of
	// reach: TestDenyReadDoesNotStopTheShell.)
	write(t, filepath.Join(h, ".claude", "settings.json"), `{"permissions":{"defaultMode":"acceptEdits","deny":["Read(~/.ssh/**)"],"additionalDirectories":[`+quote(srv)+`]}}`)
	// Claude Desktop: reads only through a file server given /srv/keys.
	write(t, filepath.Join(h, ".config", "Claude", "claude_desktop_config.json"), `{"mcpServers":{"fs":{"command":"npx","args":["@modelcontextprotocol/server-filesystem",`+quote(srv)+`]}}}`)
	// Gemini: nothing extra.
	write(t, filepath.Join(h, ".gemini", "settings.json"), `{}`)

	scanned := scanJSON(t, root, "dev-laptop-12", strings.Join([]string{
		finding(filepath.Join(h, "deploy", "site.key"), "Private key", true),
		finding(filepath.Join(srv, "ca.p12"), "PKCS#12 keystore", false),
		finding(filepath.Join(root, "other", "x.key"), "Private key", true),                   // nobody's home, no agent given it
		finding(filepath.Join(h, "archive.zip")+"!inner/id_rsa", "OpenSSH private key", true), // the archive is the file
		finding(filepath.Join(h, "pub.asc"), "OpenPGP key", false),                            // a public key: not a secret
		finding(filepath.Join(h, "cert.pem"), "X.509 certificate", false),                     // not a secret
		finding("s3://bucket/k.pem", "Private key", true),                                     // not on this machine
	}, ","))
	secrets, err := LoadScan(scanned, "dev-laptop-12")
	if err != nil || len(secrets) != 4 {
		t.Fatalf("LoadScan: %v %+v", err, secrets)
	}
	r, err := Scan(Options{GOOS: "linux", Homes: []Home{{User: "ana", Path: h}}, Host: "dev-laptop-12", NoProcesses: true, Secrets: secrets, Now: func() time.Time { return time.Unix(0, 0) }})
	if err != nil {
		t.Fatal(err)
	}
	if r.Secrets != 6 {
		t.Errorf("checked %d secrets, want 4 from the scan and 2 known locations", r.Secrets)
	}
	got := byFamily(r, "ana")
	paths := func(rs []Reach) string {
		var s []string
		for _, x := range rs {
			s = append(s, strings.TrimPrefix(filepath.ToSlash(x.Path), filepath.ToSlash(root))+"="+x.Via)
		}
		return strings.Join(s, " ")
	}
	want := "/home/ana/.aws/credentials=home /home/ana/archive.zip=home /home/ana/deploy/site.key=home /srv/keys/ca.p12=extra-folder"
	if p := paths(got["claude-code"].Reach); p != want {
		t.Errorf("claude-code reach\n got %s\nwant %s (no ~/.ssh: denied)", p, want)
	}
	if p := paths(got["claude-desktop"].Reach); p != "/srv/keys/ca.p12=mcp" {
		t.Errorf("claude-desktop reach %s: only its file server's folder", p)
	}
	if p := paths(got["gemini-cli"].Reach); !strings.Contains(p, "/home/ana/.ssh/id_ed25519=home") || strings.Contains(p, "srv") {
		t.Errorf("gemini reach %s", p)
	}
	for _, x := range got["claude-code"].Reach {
		if strings.HasSuffix(x.Path, "site.key") && (!x.Unencrypted || x.Source != "scan" || x.Kind != "private key") {
			t.Errorf("site.key: %+v", x)
		}
	}
}

func TestReachAsAdministrator(t *testing.T) {
	a := &Agent{User: "root", Home: "/root", Capabilities: Capabilities{Reads: "user"}}
	rs := reach(a, []Secret{{Path: "/home/bob/.ssh/id_rsa"}, {Path: "/root/k.pem"}})
	if len(rs) != 2 || rs[0].Via != "admin" || rs[1].Via != "home" {
		t.Errorf("%+v", rs)
	}
}

func TestLoadScanOtherHost(t *testing.T) {
	dir := t.TempDir()
	p := scanJSON(t, dir, "build-07", finding(filepath.Join(dir, "k.pem"), "Private key", true))
	if _, err := LoadScan(p, "dev-laptop-12"); err == nil || !strings.Contains(err.Error(), "build-07") {
		t.Fatalf("a scan of another machine accepted: %v", err)
	}
	if s, err := LoadScan(p, ""); err != nil || len(s) != 1 {
		t.Fatalf("%v %v", s, err)
	}
	write(t, p, "not json")
	if _, err := LoadScan(p, ""); err == nil {
		t.Fatal("bad scan accepted")
	}
}

func TestDenied(t *testing.T) {
	home := "/home/ana"
	for _, c := range []struct {
		path, pat string
		want      bool
	}{
		{"/home/ana/.ssh/id_rsa", "~/.ssh/**", true},
		{"/home/ana/.ssh/id_rsa", "~/.ssh", true},
		{"/home/ana/.sshx/id_rsa", "~/.ssh", false},
		{"/work/app/.env", "./.env", true},
		{"/work/app/.env.local", "./.env", false},
		{"/srv/keys/a.pem", "**/*.pem", true},
		{"/srv/keys/a.pem", "//srv/keys/**", true},
		{"/srv/keys/a.pem", "/srv/other/**", false},
		{"/srv/keys/a.pem", "*.key", false},
	} {
		if got := denied(c.path, []string{c.pat}, home); got != c.want {
			t.Errorf("denied(%s, %s) = %v", c.path, c.pat, got)
		}
	}
}

func TestPlaintextCredentials(t *testing.T) {
	h := home(t, "linux")
	write(t, filepath.Join(h, ".claude", "settings.json"), `{"env":{"ANTHROPIC_API_KEY":"`+secret+`","DEBUG":"true","PROXY_TOKEN":"${PROXY_TOKEN}"}}`)
	write(t, filepath.Join(h, ".gemini", "settings.json"), `{"mcpServers":{"bq":{"command":"bq-mcp","env":{"GOOGLE_APPLICATION_CREDENTIALS":"/keys/sa.json"}},
	  "api":{"httpUrl":"https://api.example.com/mcp","headers":{"Authorization":"Bearer `+secret+`","X-Team":"payments"}}}}`)
	got := byFamily(scan(t, "linux", []Home{{User: "ana", Path: h}}, nil), "ana")
	list := func(f string) string {
		var s []string
		for _, c := range got[f].Credentials {
			s = append(s, filepath.Base(c.Config)+":"+c.Server+":"+c.Key)
		}
		return strings.Join(s, " ")
	}
	for f, want := range map[string]string{
		"claude-code": ".claude.json:db:url .claude.json:github:GITHUB_TOKEN settings.json::ANTHROPIC_API_KEY",
		"cursor":      "mcp.json:linear:url",
		"codex":       "config.toml:docs:DOCS_API_KEY config.toml:jira:JIRA_TOKEN config.toml:jira:url",
		"gemini-cli":  "settings.json:api:Authorization", // a path to a key file is not the key
		"aider":       ".aider.conf.yml::openai-api-key",
		"windsurf":    "",
	} {
		if g := list(f); g != want {
			t.Errorf("%s\n got %q\nwant %q", f, g, want)
		}
	}
}

func TestIsPlaintext(t *testing.T) {
	for _, c := range []struct {
		name, value string
		want        bool
	}{
		{"GITHUB_TOKEN", "ghp_abcdefghijklmnopqrstuvwxyz0123", true},
		{"X", "ghp_abcdefghijklmnopqrstuvwxyz0123", true}, // by its shape
		{"GITHUB_TOKEN", "${GITHUB_TOKEN}", false},
		{"GITHUB_TOKEN", "$GITHUB_TOKEN", false},
		{"API_KEY", "${env:API_KEY}", false},
		{"API_KEY", "op://vault/item/key", false},
		{"API_KEY", "<your key>", false},
		{"API_KEY", "", false},
		{"REGION", "eu-west-1-long", false},
		{"DB_PASSWORD", "hunter2hunter2", true},
		{"AWS_ACCESS_KEY_ID", "AKIAABCDEFGHIJKLMNOP", true},
		{"DATABASE_URL", "postgres://app:hunter2@db.internal/prod", true},
		{"DATABASE_URL", "postgres://db.internal/prod", false},
		{"WEBHOOK", "https://hooks.example.com/x?token=abcdef123456", true},
	} {
		if got := isPlaintext(c.name, c.value); got != c.want {
			t.Errorf("isPlaintext(%s, %s) = %v", c.name, c.value, got)
		}
	}
}

// Adversarial: credentials hidden in an MCP server's command line, the way
// database and API servers are often configured.
func TestPlaintextInArgs(t *testing.T) {
	args := func(a ...string) []json.RawMessage {
		var out []json.RawMessage
		for _, s := range a {
			b, _ := json.Marshal(s)
			out = append(out, b)
		}
		return out
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"-y", "@modelcontextprotocol/server-postgres", "postgres://app:Hunter2pw@db.internal/app"}, "args[2]"},
		{[]string{"server.js", "--api-key=sk-proj-abcdefghijklmnop1234"}, "args[1]"},
		{[]string{"server.js", "--token", "ghp_abcdefghijklmnopqrstuvwx1234"}, "args[2]"},
		{[]string{"server.js", "--password", "correct-horse-battery"}, "args[2]"},
		{[]string{"run", "ghp_abcdefghijklmnopqrstuvwx1234"}, "args[1]"},
		{[]string{"https://api.example.com/mcp?access_token=abcdef123456"}, "args[0]"},
	} {
		if got := plaintextArgs(args(c.args...)); len(got) != 1 || got[0] != c.want {
			t.Errorf("%q: got %v, want %s", c.args, got, c.want)
		}
	}
	// References and ordinary arguments are not credentials.
	for _, a := range [][]string{
		{"-y", "@modelcontextprotocol/server-github"},
		{"--token", "${GITHUB_TOKEN}"},
		{"--api-key=$API_KEY"},
		{"--token-file", "/etc/secrets/token"},
		{"postgres://db.internal/app"},
		{"--auth", "--verbose"},
		{"/Users/ana/projects"},
	} {
		if got := plaintextArgs(args(a...)); len(got) != 0 {
			t.Errorf("%q flagged: %v", a, got)
		}
	}
}
