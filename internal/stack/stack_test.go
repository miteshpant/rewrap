// SPDX-License-Identifier: FSL-1.1-ALv2

package stack

import (
	"context"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/agent"
	"github.com/miteshpant/rewrap/server"
	"github.com/miteshpant/rewrap/server/servertest"
)

func TestDefaultImage(t *testing.T) {
	for v, want := range map[string]string{
		"v0.4.0":    "ghcr.io/miteshpant/rewrap:0.4.0",
		"0.5.0":     "ghcr.io/miteshpant/rewrap:0.5.0",
		"0.5.0-dev": "ghcr.io/miteshpant/rewrap:latest",
		"dev":       "ghcr.io/miteshpant/rewrap:latest",
		"":          "ghcr.io/miteshpant/rewrap:latest",
	} {
		if got := DefaultImage(v); got != want {
			t.Errorf("DefaultImage(%q) = %q, want %q", v, got, want)
		}
	}
}

// Prepare writes a complete project, keeps its secrets on a second run, and
// never leaves secrets readable by others.
func TestPrepareKeepsSecrets(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "My Stack")
	s1, err := Prepare(Options{Dir: dir, Image: "img:1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"compose.yml", ".env", "config/agent.json", "config/audit-key", "demo/data"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Fatalf("missing %s: %v", f, err)
		}
	}
	if !s1.Demo || s1.Port != 8080 || len(s1.AdminToken) != 64 {
		t.Fatalf("defaults: %+v", s1)
	}
	env, _ := readEnv(filepath.Join(dir, ".env"))
	if env["COMPOSE_PROJECT_NAME"] != "rewrap-my-stack" || env["REWRAP_DB_PASSWORD"] == "" {
		t.Fatalf(".env: %v", env)
	}
	key1, _ := os.ReadFile(filepath.Join(dir, "config/audit-key"))
	// The team settings file is the administrator's after the first run.
	serverCfg := filepath.Join(dir, "config/server.json")
	if b, err := os.ReadFile(serverCfg); err != nil || strings.TrimSpace(string(b)) != "{}" {
		t.Fatalf("server.json = %q, %v", b, err)
	}
	edited := `{"tickets": {"jira": {"url": "https://acme.atlassian.net", "project": "SEC"}}}`
	if err := os.WriteFile(serverCfg, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	// Tracker credentials added to .env by hand survive a re-run.
	f, _ := os.OpenFile(filepath.Join(dir, ".env"), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("REWRAP_JIRA_TOKEN=\"tok\"\n")
	f.Close()

	other := t.TempDir()
	s2, err := Prepare(Options{Dir: dir, Port: 9090, ScanDir: other})
	if err != nil {
		t.Fatal(err)
	}
	key2, _ := os.ReadFile(filepath.Join(dir, "config/audit-key"))
	env2, _ := readEnv(filepath.Join(dir, ".env"))
	if s2.AdminToken != s1.AdminToken || env2["REWRAP_DB_PASSWORD"] != env["REWRAP_DB_PASSWORD"] || string(key1) != string(key2) {
		t.Fatal("a second run replaced a secret")
	}
	if b, _ := os.ReadFile(serverCfg); string(b) != edited {
		t.Fatalf("a second run replaced server.json: %s", b)
	}
	if env2["REWRAP_JIRA_TOKEN"] != "tok" {
		t.Fatal("a second run dropped a tracker credential")
	}
	if s2.Image != "img:1" || Image(dir) != "img:1" || s2.Port != 9090 || s2.Demo || s2.ScanDir != other {
		t.Fatalf("second run: %+v", s2)
	}
	if runtime.GOOS != "windows" {
		for _, f := range []string{".env", "config/audit-key", "config/agent.json", "config/server.json"} {
			fi, _ := os.Stat(filepath.Join(dir, f))
			if fi.Mode().Perm()&0o077 != 0 {
				t.Errorf("%s is readable by others: %v", f, fi.Mode())
			}
		}
		if env2["REWRAP_UID"] != strconv.Itoa(os.Getuid()) {
			t.Errorf("REWRAP_UID = %q", env2["REWRAP_UID"])
		}
	}
}

func TestPrepareRejectsBadInput(t *testing.T) {
	dir := t.TempDir()
	if _, err := Prepare(Options{Dir: dir}); err == nil {
		t.Error("no image accepted")
	}
	if _, err := Prepare(Options{Dir: dir, Image: "i", ScanDir: filepath.Join(dir, "missing")}); err == nil {
		t.Error("missing scan folder accepted")
	}
	if _, err := Prepare(Options{Dir: dir, Image: "i", Port: 70000}); err == nil {
		t.Error("port 70000 accepted")
	}
}

func TestComposeFile(t *testing.T) {
	c := string(composeFile)
	for _, want := range []string{
		`"127.0.0.1:${REWRAP_PORT:-8080}:8080"`, // UI on loopback only
		"/data:ro",                              // scanned folder read-only
		"--audit-key",                           // required with PostgreSQL
		"service_healthy",
		"REWRAP_EE_CONFIG: /config/server.json", // team settings
		"REWRAP_JIRA_TOKEN: ${REWRAP_JIRA_TOKEN:-}",
	} {
		if !strings.Contains(c, want) {
			t.Errorf("compose.yml lacks %s", want)
		}
	}
	if strings.Contains(c, "5432:5432") {
		t.Error("compose.yml publishes PostgreSQL")
	}
}

// fakeRunner stands in for docker compose: "up ... agent" starts a real
// agent in-process against the test server.
type fakeRunner struct {
	t       *testing.T
	s       *Settings
	source  string
	mu      sync.Mutex
	calls   []string
	started bool
	cancel  context.CancelFunc
}

func (f *fakeRunner) Compose(ctx context.Context, dir string, args ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, strings.Join(args, " "))
	if args[len(args)-1] != "agent" || f.started {
		return nil
	}
	a, err := agent.New(agent.Config{
		Server: f.s.URL(), TokenFile: f.s.TokenFile(), Sources: []string{f.source},
		StateDir: f.t.TempDir(), Keyring: filepath.Join(f.t.TempDir(), "kr.json"), PollInterval: "100ms",
	}, "test")
	if err != nil {
		return err
	}
	actx, cancel := context.WithCancel(context.Background())
	f.cancel, f.started = cancel, true
	go a.Run(actx)
	return nil
}

func TestUpEndToEnd(t *testing.T) {
	db, key := servertest.DB(t)
	srv, err := server.New(server.Config{DBPath: db, AuditKeyFile: key, AdminToken: "x"})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() { ts.Close(); srv.Close() })
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(ts.URL, "http://"))
	p, _ := strconv.Atoi(port)

	s, err := Prepare(Options{Dir: t.TempDir(), Image: "img", Port: p})
	if err != nil {
		t.Fatal(err)
	}
	s.AdminToken = "x" // the test server's token
	r := &fakeRunner{t: t, s: s, source: s.ScanDir}
	t.Cleanup(func() {
		if r.cancel != nil {
			r.cancel()
		}
	})
	res, err := Up(context.Background(), s, r, UpOptions{Source: s.ScanDir, Wait: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if res.Scan == nil || res.Scan.Summary.Findings == 0 || res.Scan.Summary.QuantumVulnerable == 0 {
		t.Fatalf("first scan of the demo data found nothing: %+v", res.Scan)
	}
	if res.Job == nil || res.Job.Status != "done" || res.Agent.Name != AgentName {
		t.Fatalf("result: %+v", res)
	}
	if _, err := os.Stat(s.TokenFile()); err != nil {
		t.Fatal("agent token not written")
	}
	want := []string{"up -d --wait postgres", "up -d server", "up -d --force-recreate agent"}
	if strings.Join(r.calls, "|") != strings.Join(want, "|") {
		t.Fatalf("compose calls %q, want %q", r.calls, want)
	}

	// A lost token: the agent is registered again under the same name.
	tok1, _ := os.ReadFile(s.TokenFile())
	os.Remove(s.TokenFile())
	c := &Client{Base: s.URL(), Token: "x"}
	if err := c.EnsureAgent(context.Background(), AgentName, s.TokenFile()); err != nil {
		t.Fatal(err)
	}
	tok2, _ := os.ReadFile(s.TokenFile())
	if len(tok2) == 0 || string(tok1) == string(tok2) {
		t.Fatal("lost token was not replaced")
	}

	// A valid saved token is kept as it is.
	if err := c.EnsureAgent(context.Background(), AgentName, s.TokenFile()); err != nil {
		t.Fatal(err)
	}
	if tok, _ := os.ReadFile(s.TokenFile()); string(tok) != string(tok2) {
		t.Fatal("a valid token was replaced")
	}

	// A stale token (the database was deleted with down -v, or the agent
	// removed, but the token file kept): the server rejects it, so the agent
	// is registered again instead of waiting forever for it to connect.
	os.WriteFile(s.TokenFile(), []byte("ra_stale-token-from-an-earlier-database\n"), 0o600)
	if err := c.EnsureAgent(context.Background(), AgentName, s.TokenFile()); err != nil {
		t.Fatal(err)
	}
	tok3, _ := os.ReadFile(s.TokenFile())
	if strings.Contains(string(tok3), "stale") || len(strings.TrimSpace(string(tok3))) == 0 {
		t.Fatalf("stale token kept: %q", tok3)
	}
	if ok, err := c.agentTokenValid(context.Background(), strings.TrimSpace(string(tok3))); err != nil || !ok {
		t.Fatalf("new token not accepted: ok=%v err=%v", ok, err)
	}
}

func TestImageNote(t *testing.T) {
	if n := ImageNote("ghcr.io/miteshpant/rewrap:0.6.0", "v0.7.0"); !strings.Contains(n, "rewrap up --image ghcr.io/miteshpant/rewrap:0.7.0") {
		t.Errorf("older installation: %q", n)
	}
	if n := ImageNote("ghcr.io/miteshpant/rewrap:0.7.0", "v0.7.0"); n != "" {
		t.Errorf("same version: %q", n)
	}
	if n := ImageNote("ghcr.io/miteshpant/rewrap:0.6.0", "dev"); n != "" {
		t.Errorf("development build: %q", n)
	}
}
