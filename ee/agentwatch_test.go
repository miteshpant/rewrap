package ee

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miteshpant/rewrap/agent"
	aw "github.com/miteshpant/rewrap/pkg/agentwatch"
	"github.com/miteshpant/rewrap/pkg/tickets/trackertest"
	"github.com/miteshpant/rewrap/server/api"
)

const awSecret = "sk-proj-AGENTWATCH-never-stored-0123456789"

// awReport runs agentwatch on a fake home: Claude Code in bypass mode with
// an unencrypted key in reach and a plain-text API key; Cursor asking first.
func awReport(t *testing.T, host, user string) []byte {
	t.Helper()
	h := t.TempDir()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(h, ".claude"), 0o700))
	must(os.WriteFile(filepath.Join(h, ".claude", "settings.json"), []byte(`{"permissions":{"defaultMode":"bypassPermissions"},"env":{"OPENAI_API_KEY":"`+awSecret+`"}}`), 0o600))
	must(os.MkdirAll(filepath.Join(h, ".cursor"), 0o700))
	must(os.WriteFile(filepath.Join(h, ".cursor", "mcp.json"), []byte(`{"mcpServers":{"github":{"command":"npx","env":{"GITHUB_TOKEN":"${GITHUB_TOKEN}"}}}}`), 0o600))
	r, err := aw.Scan(aw.Options{GOOS: "linux", Host: host, NoProcesses: true, Homes: []aw.Home{{User: user, Path: h}},
		Secrets: []aw.Secret{{Path: filepath.Join(h, "deploy", "site.key"), Kind: "private key", Unencrypted: true, Source: "scan"}}})
	must(err)
	b, err := json.Marshal(r)
	must(err)
	return b
}

func awCall(t *testing.T, method, url, tok, body string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, url, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestAgentwatchControlPlane(t *testing.T) {
	s, hs := setup(t, Config{})
	var a api.AgentCreated
	_, body := awCall(t, "POST", hs.URL+"/api/v1/agents", admin, `{"name":"dev-laptop-12"}`)
	json.Unmarshal([]byte(body), &a)
	rep := string(awReport(t, "dev-laptop-12", "ana"))

	// The agent uploads its report; every new medium-or-worse violation is
	// an audit event (and so reaches the SIEM).
	code, body := awCall(t, "POST", hs.URL+"/api/v1/agent/agentwatch", a.Token, rep)
	if code != 200 || !strings.Contains(body, `"agents":2`) || !strings.Contains(body, `"new_violations":4`) {
		t.Fatalf("upload: %d %s", code, body)
	}
	if code, body = awCall(t, "POST", hs.URL+"/api/v1/agent/agentwatch", a.Token, rep); !strings.Contains(body, `"new_violations":0`) {
		t.Fatalf("the same report again: %d %s", code, body)
	}
	entries, _ := s.AuditSince(0, 1000)
	var kinds []string
	for _, e := range entries {
		if strings.HasPrefix(e.Action, "agentwatch.") {
			kinds = append(kinds, e.Action)
		}
		if strings.Contains(e.Details, awSecret) {
			t.Fatal("a credential's value in the audit log")
		}
	}
	if strings.Count(strings.Join(kinds, " "), "agentwatch.violation") != 4 || strings.Count(strings.Join(kinds, " "), "agentwatch.report") != 2 {
		t.Fatalf("audit: %v", kinds)
	}
	// Only agents may use the agent route; anyone signed in may not upload junk.
	if code, _ := awCall(t, "POST", hs.URL+"/api/v1/agent/agentwatch", admin, rep); code != 403 {
		t.Fatalf("admin on the agent route: %d", code)
	}
	if code, _ := awCall(t, "POST", hs.URL+"/api/v1/ee/agentwatch/reports", admin, `{"tool":"rewrap"}`); code != 400 {
		t.Fatalf("not a report: %d", code)
	}
	// A report uploaded from the command line, for another machine.
	if code, body := awCall(t, "POST", hs.URL+"/api/v1/ee/agentwatch/reports", admin, string(awReport(t, "build-07", "ci"))); code != 200 {
		t.Fatalf("cli upload: %d %s", code, body)
	}

	// The view: totals, worst first, owners.
	code, body = get(t, hs.URL+"/api/v1/ee/agentwatch")
	var v struct {
		Policy  string         `json:"policy"`
		Totals  map[string]int `json:"totals"`
		ByOwner []struct {
			Owner string `json:"owner"`
		} `json:"by_owner"`
		Agents []struct {
			Host  string `json:"host"`
			Worst string `json:"worst"`
		} `json:"agents"`
	}
	if code != 200 || json.Unmarshal([]byte(body), &v) != nil {
		t.Fatalf("view: %d %s", code, body)
	}
	if v.Totals["machines"] != 2 || v.Totals["agents"] != 4 || v.Totals["bypass"] != 2 || v.Totals["unowned"] != 4 || v.Policy != "baseline" || v.Agents[0].Worst != "critical" {
		t.Fatalf("view: %+v", v)
	}
	if strings.Contains(body, awSecret) {
		t.Fatal("a credential's value in the view")
	}

	// The planning file's systems give owners (host: patterns).
	plan := `{"systems":[{"id":"build","name":"Build farm","owner":"platform@example.com","team":"Platform","patterns":["host:build-*"]}]}`
	if code, body := awCall(t, "PUT", hs.URL+"/api/v1/ee/plan/config", admin, plan); code != 200 {
		t.Fatalf("plan: %d %s", code, body)
	}
	_, body = get(t, hs.URL+"/api/v1/ee/agentwatch")
	v.Totals = nil
	json.Unmarshal([]byte(body), &v)
	if v.Totals["unowned"] != 2 || !strings.Contains(body, `"owner":"platform@example.com"`) {
		t.Fatalf("owners from the plan: %+v", v.Totals)
	}

	// CSV and the export for AI-security platforms.
	if code, body := get(t, hs.URL+"/api/v1/ee/agentwatch?format=csv"); code != 200 || !strings.HasPrefix(body, "host,agent,user,owner") || strings.Count(body, "\n") != 5 {
		t.Fatalf("csv: %d %s", code, body)
	}
	code, body = get(t, hs.URL+"/api/v1/ee/agentwatch/export")
	var e struct {
		Schema string `json:"schema"`
		Agents []struct {
			Family      string `json:"family"`
			Credentials []struct {
				Key string `json:"key"`
			} `json:"plaintext_credentials"`
		} `json:"agents"`
	}
	if code != 200 || json.Unmarshal([]byte(body), &e) != nil || e.Schema != "rewrap.agentwatch.export/v1" || len(e.Agents) != 4 || strings.Contains(body, awSecret) {
		t.Fatalf("export: %d %s", code, body)
	}

	// A central policy: invalid ones are refused; allowing bypass removes those violations.
	if code, _ := awCall(t, "PUT", hs.URL+"/api/v1/ee/agentwatch/policy", admin, `{"bypas":"allow"}`); code != 400 {
		t.Fatalf("typo in policy: %d", code)
	}
	if code, body := awCall(t, "PUT", hs.URL+"/api/v1/ee/agentwatch/policy", admin, `{"name":"engineering","bypass":"allow","require_owner":false}`); code != 200 {
		t.Fatalf("policy: %d %s", code, body)
	}
	_, body = get(t, hs.URL+"/api/v1/ee/agentwatch")
	v.Totals = nil
	json.Unmarshal([]byte(body), &v)
	if v.Policy != "engineering" || v.Totals["violations_critical"] != 0 || v.Totals["violations_high"] != 6 {
		t.Fatalf("with the engineering policy: %s %+v", v.Policy, v.Totals)
	}

	// Remove a machine.
	if code, _ := awCall(t, "DELETE", hs.URL+"/api/v1/ee/agentwatch/reports/upload:build-07", admin, ""); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	if code, _ := awCall(t, "DELETE", hs.URL+"/api/v1/ee/agentwatch/reports/upload:build-07", admin, ""); code != 404 {
		t.Fatalf("delete again: %d", code)
	}
}

func TestAgentwatchTickets(t *testing.T) {
	jf := &trackertest.Jira{Email: "bot@example.com", Token: "tok", Project: "SEC"}
	fake := httptest.NewServer(jf)
	defer fake.Close()
	_, hs := setup(t, Config{})
	if code, _ := awCall(t, "POST", hs.URL+"/api/v1/ee/agentwatch/tickets", admin, ""); code != 409 {
		t.Fatalf("no tracker: %d", code)
	}
	if code, body := awCall(t, "PUT", hs.URL+"/api/v1/ee/tickets/settings", admin, fmt.Sprintf(`{"tracker":"jira","url":%q,"project":"SEC","email":"bot@example.com","token":"tok"}`, fake.URL)); code != 200 {
		t.Fatalf("tracker: %d %s", code, body)
	}
	awCall(t, "POST", hs.URL+"/api/v1/ee/agentwatch/reports", admin, string(awReport(t, "dev-laptop-12", "ana")))
	// A preview files nothing.
	code, body := awCall(t, "POST", hs.URL+"/api/v1/ee/agentwatch/tickets", admin, "")
	if code != 200 || !strings.Contains(body, `"dry_run":true`) || !strings.Contains(body, `"kind":"create"`) || len(jf.Snapshot()) != 0 {
		t.Fatalf("preview: %d %s", code, body)
	}
	code, body = awCall(t, "POST", hs.URL+"/api/v1/ee/agentwatch/tickets?apply=true", admin, "")
	issues := jf.Snapshot()
	if code != 200 || len(issues) != 1 || !strings.Contains(issues[0].Summary, "AI agents: 4 policy violation(s) for unowned") {
		t.Fatalf("apply: %d %s %+v", code, body, issues)
	}
	if _, body := awCall(t, "POST", hs.URL+"/api/v1/ee/agentwatch/tickets?apply=true", admin, ""); !strings.Contains(body, `"kind":"unchanged"`) {
		t.Fatalf("again: %s", body)
	}
	// Everything allowed: the ticket closes itself.
	awCall(t, "PUT", hs.URL+"/api/v1/ee/agentwatch/policy", admin, `{"bypass":"allow","secrets_in_reach":"off","plaintext_credentials":"allow","require_owner":false}`)
	if _, body := awCall(t, "POST", hs.URL+"/api/v1/ee/agentwatch/tickets?apply=true", admin, ""); !strings.Contains(body, `"kind":"close"`) {
		t.Fatalf("close: %s", body)
	}
	if !jf.Snapshot()[0].Done {
		t.Fatal("ticket still open")
	}
}

// rewrap-agent with agentwatch turned on reports this machine's agents.
func TestAgentReportsAgents(t *testing.T) {
	_, hs := setup(t, Config{})
	var a api.AgentCreated
	_, body := awCall(t, "POST", hs.URL+"/api/v1/agents", admin, `{"name":"laptop"}`)
	json.Unmarshal([]byte(body), &a)
	h := t.TempDir()
	os.MkdirAll(filepath.Join(h, ".claude"), 0o700)
	os.WriteFile(filepath.Join(h, ".claude", "settings.json"), []byte(`{"permissions":{"defaultMode":"bypassPermissions"}}`), 0o600)
	t.Setenv("REWRAP_AGENT_TOKEN", a.Token)
	cfg := agent.Config{Server: hs.URL, Sources: []string{t.TempDir()}, StateDir: t.TempDir(),
		AgentWatch: &agent.AgentWatchConfig{Enabled: true, Homes: []string{"ana=" + h}}}
	ag, err := agent.New(cfg, "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ag.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	code, body := get(t, hs.URL+"/api/v1/ee/agentwatch")
	if code != 200 || !strings.Contains(body, `"family":"claude-code"`) || !strings.Contains(body, `"bypass":1`) || !strings.Contains(body, `"source":"laptop`) {
		t.Fatalf("view after the agent's report: %d %s", code, body)
	}
	// The next poll within the interval does not report again.
	if _, err := ag.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if bad := []*agent.AgentWatchConfig{{Enabled: true, Interval: "5s"}, {Enabled: true, LogsSince: "a month"}, {Enabled: true, Homes: []string{"/home/ana"}}}; true {
		for _, c := range bad {
			cfg.AgentWatch = c
			if _, err := agent.New(cfg, "test"); err == nil {
				t.Errorf("accepted %+v", *c)
			}
		}
	}
}

// Custom families set on the control plane reach every rewrap-agent.
func TestAgentwatchCustomFamiliesPushed(t *testing.T) {
	_, hs := setup(t, Config{})
	if code, _ := awCall(t, "PUT", hs.URL+"/api/v1/ee/agentwatch/families", admin, `{"families":[{"id":"acme","name":"A","executables":["a"]}]}`); code != 400 {
		t.Fatalf("an id without custom- accepted: %d", code)
	}
	fam := `{"families":[{"id":"custom-acme-assist","name":"Acme Assist","executables":["acme-assist"],"configs":[{"path":"~/.acme-assist/config.json","mcp":true}]}]}`
	if code, body := awCall(t, "PUT", hs.URL+"/api/v1/ee/agentwatch/families", admin, fam); code != 200 {
		t.Fatalf("families: %d %s", code, body)
	}
	if code, body := get(t, hs.URL+"/api/v1/ee/agentwatch/families"); code != 200 || !strings.Contains(body, "custom-acme-assist") {
		t.Fatalf("get families: %d %s", code, body)
	}
	var a api.AgentCreated
	_, body := awCall(t, "POST", hs.URL+"/api/v1/agents", admin, `{"name":"dev-9"}`)
	json.Unmarshal([]byte(body), &a)
	h := t.TempDir()
	os.MkdirAll(filepath.Join(h, ".acme-assist"), 0o700)
	os.WriteFile(filepath.Join(h, ".acme-assist", "config.json"), []byte(`{"mcpServers":{"wiki":{"command":"wiki-mcp"}}}`), 0o600)
	t.Setenv("REWRAP_AGENT_TOKEN", a.Token)
	ag, err := agent.New(agent.Config{Server: hs.URL, Sources: []string{t.TempDir()}, StateDir: t.TempDir(),
		AgentWatch: &agent.AgentWatchConfig{Enabled: true, Homes: []string{"ana=" + h}}}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ag.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if code, body := get(t, hs.URL+"/api/v1/ee/agentwatch"); code != 200 || !strings.Contains(body, `"family":"custom-acme-assist"`) || !strings.Contains(body, `"name":"wiki"`) {
		t.Fatalf("view: %d %s", code, body)
	}
}
