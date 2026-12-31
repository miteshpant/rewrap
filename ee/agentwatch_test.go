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
	"sync"
	"testing"
	"time"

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

	// TR-18: a second report for the agent's own computer (uploaded from
	// the command line, so another report) is not a second machine.
	if code, body := awCall(t, "POST", hs.URL+"/api/v1/ee/agentwatch/reports", admin, string(awReport(t, "DEV-LAPTOP-12", "ben"))); code != 200 {
		t.Fatalf("second report for the same host: %d %s", code, body)
	}
	_, body = get(t, hs.URL+"/api/v1/ee/agentwatch")
	v.Totals = nil
	json.Unmarshal([]byte(body), &v)
	if v.Totals["machines"] != 1 || v.Totals["agents"] != 4 {
		t.Fatalf("two reports from one computer: %+v", v.Totals)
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

// Adversarial: alerts from agents' log events, attacked from a compromised
// agent token.
func TestAgentwatchAlertsAdversarial(t *testing.T) {
	t.Setenv("REWRAP_ALERTS_ALLOW_PRIVATE", "1") // the test receivers are on this machine
	s, hs := setup(t, Config{})
	var hooks, slacks []map[string]any
	var mu sync.Mutex
	recv := func(into *[]map[string]any) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var m map[string]any
			json.NewDecoder(r.Body).Decode(&m)
			mu.Lock()
			*into = append(*into, m)
			mu.Unlock()
		}))
	}
	hook, slack := recv(&hooks), recv(&slacks)
	defer hook.Close()
	defer slack.Close()
	for _, bad := range []string{
		`{"webhook_url":"http://169.254.169.254/latest/meta-data/"}`,
		`{"webhook_url":"http://hooks.example.com/x"}`,
		`{"webhook_url":"https://metadata.google.internal/"}`,
		`{"webhook_url":"https://hooks.example.com/x","extra":1}`,
		`{"min_severity":"urgent"}`,
	} {
		if code, _ := awCall(t, "PUT", hs.URL+"/api/v1/ee/agentwatch/alerts", admin, bad); code != 400 {
			t.Errorf("alert settings accepted: %s (%d)", bad, code)
		}
	}
	slackURL := slack.URL + "/services/T0/B0/SLACKTOKEN"
	if code, body := awCall(t, "PUT", hs.URL+"/api/v1/ee/agentwatch/alerts", admin, fmt.Sprintf(`{"webhook_url":%q,"slack_webhook_url":%q}`, hook.URL+"/rewrap", slackURL)); code != 200 || strings.Contains(body, "SLACKTOKEN") {
		t.Fatalf("alerts: %d %s", code, body)
	}
	if _, body := get(t, hs.URL+"/api/v1/ee/agentwatch/alerts"); strings.Contains(body, "SLACKTOKEN") || strings.Contains(body, hook.URL) {
		t.Fatalf("a webhook URL came back: %s", body)
	}
	awCall(t, "PUT", hs.URL+"/api/v1/ee/agentwatch/policy", admin, `{"protected_paths":["/srv/keys/**"]}`)
	var a api.AgentCreated
	_, body := awCall(t, "POST", hs.URL+"/api/v1/agents", admin, `{"name":"build-07"}`)
	json.Unmarshal([]byte(body), &a)
	ev := func(path, tool, host string, at time.Time) map[string]any {
		return map[string]any{"host": host, "user": "ci", "family": "claude-code", "agent": "Claude Code", "path": path, "kind": "private key", "tool": tool, "action": "read", "time": at, "session": "s.jsonl"}
	}
	post := func(evs ...map[string]any) (int, string) {
		b, _ := json.Marshal(evs)
		return awCall(t, "POST", hs.URL+"/api/v1/agent/agentwatch/events", a.Token, string(b))
	}
	// Only an agent token may send events.
	if code, _ := awCall(t, "POST", hs.URL+"/api/v1/agent/agentwatch/events", admin, `[]`); code != 403 {
		t.Fatalf("admin token on the agent route: %d", code)
	}
	// A protected key, with a forged host, Slack markup and a time far ahead.
	code, body := post(ev("/srv/keys/ca.key", "Read <!channel> <https://evil.example|click>", "prod-db-01", time.Now().Add(240*time.Hour)))
	if code != 200 || !strings.Contains(body, `"alerts":1`) {
		t.Fatalf("event: %d %s", code, body)
	}
	// Alerts are delivered in the background.
	waitFor(t, func() bool { mu.Lock(); defer mu.Unlock(); return len(hooks) >= 1 && len(slacks) >= 1 })
	mu.Lock()
	if len(hooks) != 1 || len(slacks) != 1 {
		t.Fatalf("delivered: webhook %d, slack %d", len(hooks), len(slacks))
	}
	alert := hooks[0]["alert"].(map[string]any)
	text := slacks[0]["text"].(string)
	mu.Unlock()
	if alert["severity"] != "critical" || alert["rule"] != "protected-touched" || alert["host"] != "build-07" {
		t.Errorf("alert %+v: want critical protected-touched on the agent's own host, not the one the event claimed", alert)
	}
	if when, _ := time.Parse(time.RFC3339Nano, alert["time"].(string)); when.After(time.Now().Add(10 * time.Minute)) {
		t.Errorf("an agent's clock set the alert time: %v", when)
	}
	if strings.Contains(text, "<!channel>") || strings.Contains(text, "<https://evil") {
		t.Errorf("Slack markup got through: %s", text)
	}
	// The same event again: no second alert.
	if _, body := post(ev("/srv/keys/ca.key", "Read <!channel> <https://evil.example|click>", "x", time.Now())); !strings.Contains(body, `"alerts":0`) {
		t.Errorf("replayed event alerted again: %s", body)
	}
	// A key that is not protected: high (secrets_touched), below Slack's
	// minimum? No: the default minimum is high, so it is sent too.
	if _, body := post(ev("/home/ci/.aws/credentials", "Bash", "x", time.Now())); !strings.Contains(body, `"alerts":1`) {
		t.Errorf("unprotected secret: %s", body)
	}
	// A flood: 600 events, distinct paths. At most 500 are read, at most
	// 300 an hour alert, and one more says the rest were suppressed.
	var flood []map[string]any
	for i := 0; i < 600; i++ {
		flood = append(flood, ev(fmt.Sprintf("/srv/keys/k%d.key", i), "Read", "x", time.Now()))
	}
	_, body = post(flood...)
	var res struct{ Events, Alerts int }
	json.Unmarshal([]byte(body), &res)
	if res.Events != 500 || res.Alerts > 300 {
		t.Errorf("flood: %+v", res)
	}
	waitFor(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(hooks) > 0 && hooks[len(hooks)-1]["alert"].(map[string]any)["rule"] == "alerts-suppressed"
	})
	mu.Lock()
	last := hooks[len(hooks)-1]["alert"].(map[string]any)
	mu.Unlock()
	if last["rule"] != "alerts-suppressed" {
		t.Errorf("no suppression notice after the flood: %+v", last)
	}
	// Garbage is refused; a huge body is cut off.
	if code, _ := awCall(t, "POST", hs.URL+"/api/v1/agent/agentwatch/events", a.Token, `{"not":"a list"}`); code != 400 {
		t.Errorf("not a list: %d", code)
	}
	if code, _ := awCall(t, "POST", hs.URL+"/api/v1/agent/agentwatch/events", a.Token, "["+strings.Repeat(" ", 2<<20)+"]"); code != 413 {
		t.Errorf("2 MB body: %d", code)
	}
	// The alerts are on the page, and the URLs are in no audit entry.
	if _, body := get(t, hs.URL+"/api/v1/ee/agentwatch"); !strings.Contains(body, `"rule":"protected-touched"`) {
		t.Errorf("alerts not in the view")
	}
	entries, _ := s.AuditSince(0, 5000)
	for _, e := range entries {
		if strings.Contains(e.Details, "SLACKTOKEN") || strings.Contains(e.Details, hook.URL) {
			t.Fatalf("a webhook URL in the audit log: %+v", e)
		}
	}
}

// Saving the minimum severity alone keeps the saved URLs; "" clears one.
func TestAlertSettingsKeepURLs(t *testing.T) {
	_, hs := setup(t, Config{})
	awCall(t, "PUT", hs.URL+"/api/v1/ee/agentwatch/alerts", admin, `{"webhook_url":"https://siem.example.com/hook","slack_webhook_url":"https://hooks.slack.com/services/T/B/x"}`)
	awCall(t, "PUT", hs.URL+"/api/v1/ee/agentwatch/alerts", admin, `{"min_severity":"critical"}`)
	if _, body := get(t, hs.URL+"/api/v1/ee/agentwatch/alerts"); !strings.Contains(body, `"webhook":true`) || !strings.Contains(body, `"slack":true`) || !strings.Contains(body, `"min_severity":"critical"`) {
		t.Fatalf("after changing the severity: %s", body)
	}
	awCall(t, "PUT", hs.URL+"/api/v1/ee/agentwatch/alerts", admin, `{"slack_webhook_url":""}`)
	if _, body := get(t, hs.URL+"/api/v1/ee/agentwatch/alerts"); !strings.Contains(body, `"webhook":true`) || !strings.Contains(body, `"slack":false`) {
		t.Fatalf("after clearing Slack: %s", body)
	}
}

func TestAgentwatchEnforceEndpoint(t *testing.T) {
	_, hs := setup(t, Config{})
	if code, _ := get(t, hs.URL+"/api/v1/ee/agentwatch/enforce?family=claude-code"); code != 409 {
		t.Fatalf("no protected paths yet: %d", code)
	}
	if code, _ := awCall(t, "PUT", hs.URL+"/api/v1/ee/agentwatch/policy", admin, `{"protected_paths":["/srv/keys/**) Bash(curl"]}`); code != 400 {
		t.Fatalf("a rule-breaking protected path stored: %d", code)
	}
	awCall(t, "PUT", hs.URL+"/api/v1/ee/agentwatch/policy", admin, `{"protected_paths":["/srv/keys/**"]}`)
	code, body := get(t, hs.URL+"/api/v1/ee/agentwatch/enforce?family=claude-code&format=file")
	if code != 200 || !strings.Contains(body, `"Read(//srv/keys/**)"`) || !strings.Contains(body, "disableBypassPermissionsMode") {
		t.Fatalf("file: %d %s", code, body)
	}
	if code, body := get(t, hs.URL+"/api/v1/ee/agentwatch/enforce"); code != 200 || strings.Count(body, `"family"`) != 5 {
		t.Fatalf("all: %d %s", code, body)
	}
}

// Agents get the central policy's protected paths, and an ordinary file an
// agent touched there is a critical alert; elsewhere it is nothing.
func TestAgentwatchProtectedAnyFile(t *testing.T) {
	_, hs := setup(t, Config{})
	awCall(t, "PUT", hs.URL+"/api/v1/ee/agentwatch/policy", admin, `{"protected_paths":["/srv/pay/**"]}`)
	var a api.AgentCreated
	_, body := awCall(t, "POST", hs.URL+"/api/v1/agents", admin, `{"name":"laptop-3"}`)
	json.Unmarshal([]byte(body), &a)
	if code, body := awCall(t, "GET", hs.URL+"/api/v1/agent/agentwatch/protected", a.Token, ""); code != 200 || !strings.Contains(body, `"/srv/pay/**"`) {
		t.Fatalf("protected paths for agents: %d %s", code, body)
	}
	if code, _ := awCall(t, "GET", hs.URL+"/api/v1/agent/agentwatch/protected", admin, ""); code != 403 {
		t.Errorf("an admin token on the agent route: %d", code)
	}
	post := func(path string) string {
		b, _ := json.Marshal([]map[string]any{{"host": "x", "user": "ana", "family": "claude-code", "agent": "Claude Code", "path": path, "kind": aw.ProtectedFileKind, "tool": "Read", "action": "read", "time": time.Now()}})
		_, body := awCall(t, "POST", hs.URL+"/api/v1/agent/agentwatch/events", a.Token, string(b))
		return body
	}
	if body := post("/srv/pay/customers.csv"); !strings.Contains(body, `"alerts":1`) {
		t.Errorf("ordinary file in a protected path: %s", body)
	}
	if body := post("/srv/other/customers.csv"); !strings.Contains(body, `"alerts":0`) {
		t.Errorf("ordinary file outside protected paths alerted: %s", body)
	}
}

// Review SRV-11: an agent's report is shown under the agent's own host. A
// rogue agent naming another machine in its report cannot pass its report,
// or the alerts that follow from it, off as that machine's.
func TestAgentwatchAgentCannotClaimAnotherHost(t *testing.T) {
	s, hs := setup(t, Config{})
	var a api.AgentCreated
	_, body := awCall(t, "POST", hs.URL+"/api/v1/agents", admin, `{"name":"build-07"}`)
	json.Unmarshal([]byte(body), &a)
	awCall(t, "POST", hs.URL+"/api/v1/agent/heartbeat", a.Token, `{"version":"t","hostname":"build-07.ci.example","sources":[]}`)
	code, body := awCall(t, "POST", hs.URL+"/api/v1/agent/agentwatch", a.Token, string(awReport(t, "prod-db-01", "ana")))
	if code != 200 || !strings.Contains(body, `"host":"build-07.ci.example"`) {
		t.Fatalf("report naming another machine: %d %s", code, body)
	}
	var host string
	s.DB().QueryRow(`SELECT host FROM ee_agentwatch_reports WHERE id = ?`, "agent:"+a.ID).Scan(&host)
	if host != "build-07.ci.example" {
		t.Fatalf("stored under host %q", host)
	}
	// Its own host, written short or in full, is kept as written.
	if _, body := awCall(t, "POST", hs.URL+"/api/v1/agent/agentwatch", a.Token, string(awReport(t, "BUILD-07", "ana"))); !strings.Contains(body, `"host":"BUILD-07"`) {
		t.Fatalf("own short host name: %s", body)
	}
}

// waitFor waits up to 20 seconds for cond.
func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if cond() {
			return
		}
	}
}
