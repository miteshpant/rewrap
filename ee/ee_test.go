package ee

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/miteshpant/rewrap/server/servertest"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/ee/auditx"
	"github.com/miteshpant/rewrap/ee/planning"
	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/pkg/tickets/trackertest"
	"github.com/miteshpant/rewrap/server"
	"github.com/miteshpant/rewrap/server/api"
)

const admin = "admin"

func setup(t *testing.T, cfg Config) (*server.Server, *httptest.Server) {
	t.Helper()
	db, key := servertest.DB(t)
	s, err := server.New(server.Config{DBPath: db, AuditKeyFile: key, AdminToken: admin})
	if err != nil {
		t.Fatal(err)
	}
	exts, err := Extensions(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Use(exts...); err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(func() { hs.Close(); s.Close() })
	return s, hs
}

func get(t *testing.T, url string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("Authorization", "Bearer "+admin)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// seedScan stores a scan through the public agent API.
func seedScan(t *testing.T, hs *httptest.Server, host ...string) {
	t.Helper()
	call := func(method, path, tok string, body any, out any) {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(method, hs.URL+path, strings.NewReader(string(b)))
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if out != nil {
			json.NewDecoder(resp.Body).Decode(out)
		}
	}
	var a api.AgentCreated
	call("POST", "/api/v1/agents", admin, map[string]string{"name": "a"}, &a)
	call("POST", "/api/v1/agent/heartbeat", a.Token, api.Heartbeat{Sources: []string{"/data"}}, nil)
	var j api.Job
	call("POST", "/api/v1/jobs", admin, api.JobRequest{Kind: api.JobScan, AgentID: a.ID, Location: "/data"}, &j)
	call("POST", "/api/v1/agent/jobs/claim", a.Token, nil, nil)
	res := &scan.Result{Source: "/data", Host: strings.Join(host, ""), Finished: time.Now().UTC(), Score: 20, Summary: scan.Summary{Findings: 1, QuantumVulnerable: 1, ByRisk: map[string]int{"high": 1}},
		Findings: []scan.Finding{{Location: "/data/a.gpg", Format: scan.FormatOpenPGP, Risk: algo.RiskHigh, QuantumVulnerable: true, Algorithms: []algo.Info{algo.Classify("RSA")}}}}
	call("POST", "/api/v1/agent/jobs/"+j.ID+"/complete", a.Token, api.Completion{Status: api.StatusDone, Scan: res}, nil)
}

func TestComplianceAndCBOMRoutes(t *testing.T) {
	_, hs := setup(t, Config{})
	seedScan(t, hs)
	code, body := get(t, hs.URL+"/api/v1/ee/compliance")
	if code != 200 || !strings.Contains(body, "cnsa-2.0") {
		t.Fatalf("packs: %d %s", code, body)
	}
	code, body = get(t, hs.URL+"/api/v1/ee/compliance/nist-pqc")
	if code != 200 || !strings.Contains(body, `"status":"fail"`) || !strings.Contains(body, "/data/a.gpg") {
		t.Fatalf("nist-pqc: %d %s", code, body)
	}
	code, body = get(t, hs.URL+"/api/v1/ee/compliance/dora?format=html")
	if code != 200 || !strings.Contains(body, "<!DOCTYPE html>") {
		t.Fatalf("dora html: %d", code)
	}
	if code, _ := get(t, hs.URL+"/api/v1/ee/compliance/nope"); code != 404 {
		t.Fatalf("unknown pack: %d", code)
	}
	code, body = get(t, hs.URL+"/api/v1/ee/cbom")
	if code != 200 || !strings.Contains(body, `"bomFormat": "CycloneDX"`) || !strings.Contains(body, "/data/a.gpg") {
		t.Fatalf("cbom: %d", code)
	}
}

func TestAuditExport(t *testing.T) {
	_, hs := setup(t, Config{})
	seedScan(t, hs)
	code, body := get(t, hs.URL+"/api/v1/ee/audit/export?format=jsonl")
	lines := strings.Split(strings.TrimSpace(body), "\n")
	if code != 200 || len(lines) < 3 {
		t.Fatalf("jsonl: %d %q", code, body)
	}
	var e api.AuditEntry
	if json.Unmarshal([]byte(lines[0]), &e) != nil || e.Seq != 1 || e.Hash == "" {
		t.Fatalf("first entry %s", lines[0])
	}
	code, body = get(t, hs.URL+"/api/v1/ee/audit/export?format=cef")
	if code != 200 || !strings.HasPrefix(body, "CEF:0|Rewrap|Rewrap|") || !strings.Contains(body, "act=agent.create") {
		t.Fatalf("cef: %d %s", code, body)
	}
}

func TestCEFEscaping(t *testing.T) {
	line := auditx.CEF(api.AuditEntry{Seq: 1, Time: time.Unix(0, 0), Actor: `a|b\c`, Action: "x=y", Details: "line1\nline2 = |"})
	head := strings.SplitN(line, "|", 8)
	if len(head) != 8 || strings.Contains(head[7], "\n") || !strings.Contains(head[7], `suser=a|b\\c`) || !strings.Contains(head[7], `msg=line1\nline2 \= |`) {
		t.Fatalf("bad CEF escaping: %q", line)
	}
}

func TestAuditForwarder(t *testing.T) {
	var mu sync.Mutex
	var got []string
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer siem" {
			w.WriteHeader(401)
			return
		}
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, strings.Split(strings.TrimSpace(string(b)), "\n")...)
		mu.Unlock()
	}))
	defer sink.Close()
	t.Setenv("SIEM_TOKEN", "siem")
	s, hs := setup(t, Config{})
	seedScan(t, hs)
	f := &auditx.Forwarder{Server: s, Config: auditx.ForwardConfig{URL: sink.URL, Format: "jsonl", TokenEnv: "SIEM_TOKEN"}}
	n, err := f.FlushOnce(context.Background())
	if err != nil || n < 3 || len(got) != n {
		t.Fatalf("first flush sent %d (%v), sink got %d", n, err, len(got))
	}
	// Nothing new: nothing sent.
	if n, _ := f.FlushOnce(context.Background()); n != 0 {
		t.Fatalf("second flush resent %d entries", n)
	}
	s.Audit("tester", "manual.event", "", "")
	if n, _ := f.FlushOnce(context.Background()); n != 1 {
		t.Fatalf("third flush sent %d, want 1", n)
	}
}

// Review SRV-2: a collector that refuses large requests (most do, at a
// megabyte or so) must not stall forwarding for good. Many large entries
// go in several smaller requests, and an entry written whole by an earlier
// version (megabytes of agent error text) is forwarded shortened.
func TestAuditForwarderBoundsRequests(t *testing.T) {
	var mu sync.Mutex
	lines, biggest := 0, 0
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > 1_000_000 {
			w.WriteHeader(413)
			return
		}
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		lines += strings.Count(string(b), "\n")
		biggest = max(biggest, len(b))
		mu.Unlock()
	}))
	defer sink.Close()
	s, _ := setup(t, Config{})
	for i := range 200 {
		s.Audit("agent", "job.complete", fmt.Sprint(i), strings.Repeat("E", 15<<10))
	}
	// As an earlier version stored it: 5 MB of details in one entry.
	var seq int64
	s.DB().QueryRow(`SELECT MAX(seq) FROM audit`).Scan(&seq)
	if _, err := s.DB().Exec(`INSERT INTO audit(seq, ts, actor, action, target, details, prev_hash, hash, hv) VALUES(?,?,?,?,?,?,?,?,2)`,
		seq+1, time.Now().UTC().Format(time.RFC3339Nano), "rogue", "job.complete", "job_x", strings.Repeat("X", 5<<20), "p", "h"); err != nil {
		t.Fatal(err)
	}
	f := &auditx.Forwarder{Server: s, Config: auditx.ForwardConfig{URL: sink.URL, Format: "jsonl"}}
	n, err := f.FlushOnce(context.Background())
	if err != nil {
		t.Fatalf("flush stalled after %d entries: %v", n, err)
	}
	if n < 201 || lines != n || biggest > 1_000_000 {
		t.Fatalf("sent %d entries, collector got %d lines, biggest request %d bytes", n, lines, biggest)
	}
	if n, _ := f.FlushOnce(context.Background()); n != 0 {
		t.Fatalf("second flush resent %d entries", n)
	}
}

func TestLoadConfig(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ee.json")
	os.WriteFile(p, []byte(`{"session_ttl": "8h", "secure_cookie": true, "audit_forward": {"url": "https://siem.example.com/ingest", "format": "cef"}}`), 0o600)
	cfg, err := Load(p)
	if err != nil || cfg.SessionTTL != "8h" || cfg.AuditForward.Format != "cef" {
		t.Fatalf("Load: %+v %v", cfg, err)
	}
	os.WriteFile(p, []byte(`{"unknown": 1}`), 0o600)
	if _, err := Load(p); err == nil {
		t.Fatal("unknown field accepted")
	}
	// A syntax error names the line, as the team guide promises.
	os.WriteFile(p, []byte("{\n  \"tickets\": {\n    \"unassigned\": true,\n  }\n}\n"), 0o600)
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "line 4, column 3") {
		t.Fatalf("trailing comma: %v", err)
	}
	if _, err := Extensions(Config{SessionTTL: "soon"}); err == nil {
		t.Fatal("bad duration accepted")
	}
	// Review SRV-1: each tenant can name its own client secret variable.
	t.Setenv("REWRAP_OIDC_CLIENT_SECRET", "shared")
	t.Setenv("ACME_OIDC_SECRET", "acme-own")
	os.WriteFile(p, []byte(`{"sso":{"issuer":"https://idp.example","client_id":"x","redirect_url":"https://x/cb","client_secret_env":"ACME_OIDC_SECRET"}}`), 0o600)
	if cfg, err := Load(p); err != nil || cfg.SSO.ClientSecret != "acme-own" {
		t.Fatalf("client_secret_env: %v %+v", err, cfg.SSO)
	}
	os.WriteFile(p, []byte(`{"sso":{"issuer":"https://idp.example","client_id":"x","redirect_url":"https://x/cb"}}`), 0o600)
	if cfg, err := Load(p); err != nil || cfg.SSO.ClientSecret != "shared" {
		t.Fatalf("default variable: %v %+v", err, cfg.SSO)
	}
}

func TestPlanningRoutes(t *testing.T) {
	_, hs := setup(t, Config{})
	seedScan(t, hs)
	put := func(body string) (int, string) {
		req, _ := http.NewRequest("PUT", hs.URL+"/api/v1/ee/plan/config", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+admin)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	// Without a name in the planning file, the board report uses the one
	// given in the setup guide.
	req, _ := http.NewRequest("PUT", hs.URL+"/api/v1/setup", strings.NewReader(`{"org_name":"Acme Setup"}`))
	req.Header.Set("Authorization", "Bearer "+admin)
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 200 {
		t.Fatalf("setup: %v %v", resp, err)
	}
	if code, body := get(t, hs.URL+"/api/v1/ee/plan?format=html"); code != 200 || !strings.Contains(body, "Acme Setup") {
		t.Fatalf("board without organization: %d", code)
	}
	if code, body := put(`{"systems":[{"id":"x","name":"X","patterns":["/data/"],"classification":"top-secret"}]}`); code != 400 || !strings.Contains(body, "classification") {
		t.Fatalf("invalid config: %d %s", code, body)
	}
	cfg := `{"organization":"Example Corp","systems":[{"id":"archive","name":"Archive","owner":"sec@example.com","classification":"restricted",
		"exposure":"backup","patterns":["/data/"],"target_date":"2027-06-30"}],
		"exceptions":[{"id":"ex1","pattern":"/data/vendor/","reason":"vendor format","approver":"ciso@example.com","expires":"2027-01-31"}]}`
	if code, body := put(cfg); code != 200 {
		t.Fatalf("put config: %d %s", code, body)
	}
	code, body := get(t, hs.URL+"/api/v1/ee/plan/config")
	if code != 200 || !strings.Contains(body, `"Archive"`) {
		t.Fatalf("get config: %d %s", code, body)
	}
	code, body = get(t, hs.URL+"/api/v1/ee/plan")
	var p struct {
		Totals struct {
			AtRisk int `json:"at_risk"`
		} `json:"totals"`
		TopRisks []struct {
			System string `json:"system"`
		} `json:"top_risks"`
		Trend []struct {
			AtRisk int `json:"at_risk"`
		} `json:"trend"`
	}
	if code != 200 || json.Unmarshal([]byte(body), &p) != nil || p.Totals.AtRisk != 1 || len(p.TopRisks) != 1 || p.TopRisks[0].System != "archive" || len(p.Trend) != 1 || p.Trend[0].AtRisk != 1 {
		t.Fatalf("plan: %d %s", code, body)
	}
	code, body = get(t, hs.URL+"/api/v1/ee/plan?format=html")
	if code != 200 || !strings.Contains(body, "Example Corp") || !strings.Contains(body, "Archive") {
		t.Fatalf("board: %d", code)
	}
	code, body = get(t, hs.URL+"/api/v1/ee/plan?format=csv")
	if code != 200 || !strings.HasPrefix(body, "score,location") {
		t.Fatalf("csv: %d %s", code, body)
	}
	// Supplier CBOM: attributed to the vendor in the plan.
	if code, body := put(`{"systems":[],"vendors":[{"id":"acme","name":"Acme","status":"unknown"}]}`); code != 200 {
		t.Fatalf("vendors: %d %s", code, body)
	}
	// A vendor the planning file does not know yet is accepted with a
	// warning: its findings would otherwise belong to nobody, silently.
	req, _ = http.NewRequest("POST", hs.URL+"/api/v1/ee/plan/cbom?vendor=Acme", strings.NewReader(`{"bomFormat":"CycloneDX","specVersion":"1.6"}`))
	req.Header.Set("Authorization", "Bearer "+admin)
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 201 {
		t.Fatalf("unknown vendor: %v %v", resp.StatusCode, err)
	} else {
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if !strings.Contains(string(b), `not in the planning file yet`) {
			t.Fatalf("no warning for an unknown vendor: %s", b)
		}
	}
	req, _ = http.NewRequest("POST", hs.URL+"/api/v1/ee/plan/cbom?vendor=acme", strings.NewReader(`{"bomFormat":"CycloneDX","specVersion":"1.6",
		"components":[{"type":"application","bom-ref":"app","name":"Gateway"},{"type":"cryptographic-asset","bom-ref":"a","name":"RSA-2048",
		"cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"pke","nistQuantumSecurityLevel":0}}}],
		"dependencies":[{"ref":"app","dependsOn":["a"]}]}`))
	req.Header.Set("Authorization", "Bearer "+admin)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 201 {
		t.Fatalf("cbom import: %v %v", resp.StatusCode, err)
	}
	resp.Body.Close()
	code, body = get(t, hs.URL+"/api/v1/ee/plan")
	if code != 200 || !strings.Contains(body, `"vendors_without_plan":1`) || !strings.Contains(body, `"vendor":"acme"`) {
		t.Fatalf("vendor exposure missing from plan: %s", body)
	}
	code, body = get(t, hs.URL+"/api/v1/audit")
	if code != 200 || !strings.Contains(body, "plan.config.update") || !strings.Contains(body, "scan.import") {
		t.Fatalf("config change not audited: %d", code)
	}
	// The entry says what changed, not only the counts.
	if !strings.Contains(body, `changes`) || !strings.Contains(body, `vendor \\\"acme\\\" added`) {
		t.Fatalf("config change audited without the change: %s", body)
	}
}

// Configs written for v0.1.0 may still name a license file; licenses are
// gone, so the key is accepted and ignored instead of stopping the server.
func TestLoadConfigAcceptsRetiredLicenseFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ee.json")
	os.WriteFile(p, []byte(`{"session_ttl": "8h", "license_file": "/etc/rewrap/license.key"}`), 0o600)
	cfg, err := Load(p)
	if err != nil || cfg.SessionTTL != "8h" {
		t.Fatalf("v0.1.0 config refused: %+v %v", cfg, err)
	}
	if _, err := Extensions(cfg); err != nil {
		t.Fatal(err)
	}
}

// A4: importing a CMDB export assigns findings to owners, including local
// files through the host of the agent that scanned them.
func TestOwnerImport(t *testing.T) {
	_, hs := setup(t, Config{})
	seedScan(t, hs, "files-01.corp.example.com")
	post := func(query, body string) (int, map[string]any) {
		req, _ := http.NewRequest("POST", hs.URL+"/api/v1/ee/plan/owners"+query, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+admin)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	// Before: the finding has no owner.
	code, out := post("?source=cmdb", "Application,Owner,Host name\nPayroll,Ana,pay-01\n")
	if code != 200 || out["totals"].(map[string]any)["owner_coverage"].(float64) != 0 {
		t.Fatalf("unrelated import: %d %v", code, out)
	}
	if gaps := out["unowned"].([]any); len(gaps) != 1 || gaps[0].(map[string]any)["where"] != "host:files-01.corp.example.com" {
		t.Fatalf("gap not reported: %v", out["unowned"])
	}
	// The newer export of the same source names the file server too.
	code, out = post("?source=cmdb", "Application,Owner,Support group,Host name\nFile Server,Dana,Storage,files-01\n")
	if code != 200 || out["added"].(float64) != 1 || out["removed"].(float64) != 1 {
		t.Fatalf("re-import: %d %v", code, out)
	}
	tot := out["totals"].(map[string]any)
	if tot["owner_coverage"].(float64) != 100 || tot["owned"].(float64) != 1 {
		t.Fatalf("coverage after import: %v", tot)
	}
	code, body := get(t, hs.URL+"/api/v1/ee/plan")
	if code != 200 || !strings.Contains(body, `"owner":"Dana"`) || strings.Contains(body, "Payroll") {
		t.Fatalf("plan after import: %s", body)
	}
	for name, c := range map[string]struct{ q, body string }{
		"no application": {"", "Host,Owner\nh,o\n"},
		"unknown column": {"?app=Nope", "Application,Host\nA,h\n"},
		"long source":    {"?source=" + strings.Repeat("x", 101), "Application,Host\nA,h\n"},
	} {
		if code, out := post(c.q, c.body); code != 400 {
			t.Errorf("%s: %d %v", name, code, out)
		}
	}
	if code, body := get(t, hs.URL+"/api/v1/audit"); code != 200 || !strings.Contains(body, "plan.owners.import") {
		t.Fatalf("import not audited")
	}
}

// A5: the plan's applications become ServiceNow tickets through the server:
// preview, apply, nothing on a second run, and the sync is audited.
func TestTicketSync(t *testing.T) {
	sn := &trackertest.ServiceNow{Token: "sn", Groups: map[string]string{"Storage": "g1"}}
	fake := httptest.NewServer(sn)
	defer fake.Close()
	t.Setenv("REWRAP_SERVICENOW_TOKEN", "sn")
	_, hs := setup(t, Config{Tickets: &planning.TicketsConfig{ServiceNow: &planning.ServiceNowConfig{URL: fake.URL}}})
	seedScan(t, hs, "files-01")
	req := func(method, path, body string) (int, map[string]any) {
		r, _ := http.NewRequest(method, hs.URL+path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+admin)
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	if code, _ := req("POST", "/api/v1/ee/plan/owners", "Application,Owner,Support group,Host name\nFile Server,Dana,Storage,files-01\n"); code != 200 {
		t.Fatalf("owners: %d", code)
	}
	code, st := req("GET", "/api/v1/ee/tickets", "")
	if code != 200 || st["configured"] != true || st["tracker"] != "servicenow" {
		t.Fatalf("status: %d %v", code, st)
	}
	code, run := req("POST", "/api/v1/ee/tickets/sync", "")
	if code != 200 || run["dry_run"] != true || len(run["actions"].([]any)) != 1 || sn.Writes != 0 {
		t.Fatalf("preview: %d %v (writes %d)", code, run, sn.Writes)
	}
	code, run = req("POST", "/api/v1/ee/tickets/sync?apply=true", "")
	acts := run["actions"].([]any)
	if code != 200 || len(acts) != 1 || acts[0].(map[string]any)["kind"] != "create" || acts[0].(map[string]any)["ticket"] != "INC0000001" {
		t.Fatalf("apply: %d %v", code, run)
	}
	sn.Lock()
	rec := sn.Records[0]
	sn.Unlock()
	if rec["assignment_group"] != "g1" || rec["assigned_to"] != "Dana" || rec["correlation_id"] != "rewrap:file-server" {
		t.Fatalf("record: %v", rec)
	}
	if _, run = req("POST", "/api/v1/ee/tickets/sync?apply=true", ""); len(run["actions"].([]any)) != 0 {
		t.Fatalf("second run: %v", run)
	}
	// Nothing changed, yet the Plan page still lists the ticket: it is in
	// "tickets", marked unchanged, with its link.
	if tk, _ := run["tickets"].([]any); len(tk) != 1 || tk[0].(map[string]any)["kind"] != "unchanged" || tk[0].(map[string]any)["ticket"] != "INC0000001" || tk[0].(map[string]any)["url"] == "" {
		t.Fatalf("second run lists no ticket: %v", run)
	}
	if _, st = req("GET", "/api/v1/ee/tickets", ""); st["last"].(map[string]any)["by"] == "" {
		t.Fatalf("last run not kept: %v", st)
	}
	if code, body := get(t, hs.URL+"/api/v1/audit"); code != 200 || !strings.Contains(body, "tickets.sync") {
		t.Fatal("sync not audited")
	}
}

func TestTicketsNotConfigured(t *testing.T) {
	_, hs := setup(t, Config{})
	code, body := get(t, hs.URL+"/api/v1/ee/tickets")
	if code != 200 || !strings.Contains(body, `"configured":false`) {
		t.Fatalf("status: %d %s", code, body)
	}
	r, _ := http.NewRequest("POST", hs.URL+"/api/v1/ee/tickets/sync", nil)
	r.Header.Set("Authorization", "Bearer "+admin)
	resp, _ := http.DefaultClient.Do(r)
	if resp.StatusCode != 400 {
		t.Fatalf("sync without a tracker: %d", resp.StatusCode)
	}
	resp.Body.Close()
}

// B10: Jira connected from the browser. The token is stored encrypted, never
// sent back or written to the audit log; a changed address does not inherit
// it; a tracker in the configuration file cannot be changed this way.
func TestTicketSettingsInBrowser(t *testing.T) {
	jf := &trackertest.Jira{Email: "bot@example.com", Token: "secret-tok-42", Project: "SEC"}
	fake := httptest.NewServer(jf)
	defer fake.Close()
	s, hs := setup(t, Config{})
	seedScan(t, hs, "files-01")
	req := func(method, path, body string) (int, string) {
		r, _ := http.NewRequest(method, hs.URL+path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+admin)
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := req("GET", "/api/v1/ee/tickets/settings", ""); code != 200 || !strings.Contains(body, `"source":"none"`) {
		t.Fatalf("empty settings: %d %s", code, body)
	}
	settings := func(url, token string) string {
		return fmt.Sprintf(`{"tracker":"jira","url":%q,"project":"sec","email":"bot@example.com","token":%q,"unassigned":true}`, url, token)
	}
	// A wrong token is caught by Test connection, before anything is saved.
	if code, body := req("POST", "/api/v1/ee/tickets/test", settings(fake.URL, "wrong")); code != 200 || !strings.Contains(body, `"ok":false`) || !strings.Contains(body, "401") {
		t.Fatalf("test with a wrong token: %d %s", code, body)
	}
	// Plain HTTP to a public address is refused: credentials would cross the internet unencrypted.
	if code, body := req("PUT", "/api/v1/ee/tickets/settings", settings("http://acme.atlassian.net", "secret-tok-42")); code != 400 || !strings.Contains(body, "https") {
		t.Fatalf("public http: %d %s", code, body)
	}
	code, body := req("PUT", "/api/v1/ee/tickets/settings", settings(fake.URL, "secret-tok-42"))
	if code != 200 || strings.Contains(body, "secret-tok-42") || !strings.Contains(body, `"has_token":true`) || !strings.Contains(body, `"project":"SEC"`) {
		t.Fatalf("save: %d %s", code, body)
	}
	raw, _ := s.Setting("tickets_settings")
	if raw == "" || strings.Contains(raw, "secret-tok-42") {
		t.Fatalf("stored settings hold the token in clear: %s", raw)
	}
	if code, body := req("GET", "/api/v1/ee/tickets/settings", ""); code != 200 || strings.Contains(body, "secret-tok-42") || !strings.Contains(body, `"source":"browser"`) {
		t.Fatalf("read back: %d %s", code, body)
	}
	if code, body := req("POST", "/api/v1/ee/tickets/test", ""); code != 200 || !strings.Contains(body, `"ok":true`) || !strings.Contains(body, "SEC") {
		t.Fatalf("test stored: %d %s", code, body)
	}
	if code, body := req("GET", "/api/v1/ee/tickets", ""); code != 200 || !strings.Contains(body, `"configured":true`) || !strings.Contains(body, `"source":"browser"`) {
		t.Fatalf("status: %d %s", code, body)
	}
	// Saving again without a token keeps it; a new address does not get it.
	if code, body := req("PUT", "/api/v1/ee/tickets/settings", settings(fake.URL, "")); code != 200 || !strings.Contains(body, `"has_token":true`) {
		t.Fatalf("update keeping the token: %d %s", code, body)
	}
	if code, body := req("PUT", "/api/v1/ee/tickets/settings", settings("https://other.atlassian.net", "")); code != 400 || !strings.Contains(body, "token") {
		t.Fatalf("token carried to a new address: %d %s", code, body)
	}
	// Unassigned places become tickets in the fake Jira.
	if code, body := req("POST", "/api/v1/ee/tickets/sync?apply=true", ""); code != 200 || !strings.Contains(body, `"kind":"create"`) {
		t.Fatalf("sync: %d %s", code, body)
	}
	if code, body := get(t, hs.URL+"/api/v1/audit"); code != 200 || !strings.Contains(body, "tickets.settings.update") || strings.Contains(body, "secret-tok-42") {
		t.Fatalf("audit: %d (token present: %v)", code, strings.Contains(body, "secret-tok-42"))
	}
	if code, _ := req("DELETE", "/api/v1/ee/tickets/settings", ""); code != 204 {
		t.Fatalf("disconnect: %d", code)
	}
	if code, body := req("GET", "/api/v1/ee/tickets", ""); code != 200 || !strings.Contains(body, `"configured":false`) {
		t.Fatalf("after disconnect: %d %s", code, body)
	}

	// A tracker in the configuration file wins and is read-only here.
	t.Setenv("REWRAP_SERVICENOW_TOKEN", "sn")
	_, hs2 := setup(t, Config{Tickets: &planning.TicketsConfig{ServiceNow: &planning.ServiceNowConfig{URL: "https://acme.service-now.com"}}})
	hs = hs2
	if code, body := req("GET", "/api/v1/ee/tickets/settings", ""); code != 200 || !strings.Contains(body, `"source":"file"`) {
		t.Fatalf("file settings: %d %s", code, body)
	}
	if code, _ := req("PUT", "/api/v1/ee/tickets/settings", settings(fake.URL, "x")); code != 409 {
		t.Fatalf("browser change over a file tracker: %d", code)
	}
}

// A6: the trend dashboard replays history day by day, per organization and
// per application, and exports CSV.
func TestTrends(t *testing.T) {
	s, hs := setup(t, Config{})
	do := func(method, path, ctype, body string) (int, []byte) {
		r, _ := http.NewRequest(method, hs.URL+path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+admin)
		r.Header.Set("Content-Type", ctype)
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}
	if code, b := do("POST", "/api/v1/ee/plan/owners", "text/plain", "Application,Owner,Host name\nPayments,Priya,pay-01\nHR,Tom,hr-01\n"); code != 200 {
		t.Fatalf("owners: %s", b)
	}
	rsa := []algo.Info{algo.Classify("RSA-2048")}
	f := func(loc string, r algo.Risk) scan.Finding {
		return scan.Finding{Location: loc, Risk: r, QuantumVulnerable: r != algo.RiskNone, Algorithms: rsa}
	}
	importAt := func(daysAgo int, source string, fs ...scan.Finding) {
		b, _ := json.Marshal(scan.Result{Source: source, Findings: fs})
		code, out := do("POST", "/api/v1/scans/import", "application/json", string(b))
		var res struct{ ID string }
		if json.Unmarshal(out, &res); code != 201 {
			t.Fatalf("import: %d %s", code, out)
		}
		when := time.Now().UTC().AddDate(0, 0, -daysAgo).Format(time.RFC3339Nano)
		if _, err := s.DB().Exec(`UPDATE scans SET finished = ? WHERE id = ?`, when, res.ID); err != nil {
			t.Fatal(err)
		}
	}
	importAt(20, "tls://pay-01", f("tls://pay-01:443", algo.RiskCritical), f("tls://pay-01:8443", algo.RiskCritical), f("tls://pay-01:9443", algo.RiskCritical), f("tls://pay-01:10443", algo.RiskCritical))
	importAt(20, "ssh://hr-01", f("ssh://hr-01:22", algo.RiskHigh), f("ssh://hr-01:2222", algo.RiskHigh))
	importAt(10, "tls://pay-01", f("tls://pay-01:443", algo.RiskCritical), f("tls://pay-01:8443", algo.RiskCritical), f("tls://pay-01:9443", algo.RiskNone), f("tls://pay-01:10443", algo.RiskNone))
	importAt(2, "ssh://hr-01", f("ssh://hr-01:22", algo.RiskNone), f("ssh://hr-01:2222", algo.RiskNone))

	code, b := do("GET", "/api/v1/ee/trends?days=30", "", "")
	var tr planning.Trends
	if code != 200 || json.Unmarshal(b, &tr) != nil {
		t.Fatalf("trends: %d %s", code, b)
	}
	if len(tr.Points) != 21 { // day -20 to today; nothing before the first scan
		t.Fatalf("%d points: %+v", len(tr.Points), tr.Points)
	}
	at := func(i int) planning.TrendPoint { return tr.Points[i] }
	if at(0).AtRisk != 6 || at(0).Critical != 4 || at(0).Owned != 6 || at(0).Sources != 2 {
		t.Fatalf("day -20: %+v", at(0))
	}
	if at(10).AtRisk != 4 || at(10).Critical != 2 || at(9).AtRisk != 6 {
		t.Fatalf("day -10: %+v (day before %+v)", at(10), at(9))
	}
	last := at(len(tr.Points) - 1)
	if last.AtRisk != 2 || last.Score <= at(0).Score || last.Progress != 66 || at(0).Progress != 0 {
		t.Fatalf("today: %+v, first %+v", last, at(0))
	}
	bySys := map[string]planning.SystemTrend{}
	for _, s := range tr.Systems {
		bySys[s.Name] = s
	}
	if p := bySys["Payments"]; p.Start != 4 || p.Now != 2 || p.Change != -2 || p.Owner != "Priya" || len(p.Points) != 21 {
		t.Fatalf("payments: %+v", p)
	}
	if h := bySys["HR"]; h.Start != 2 || h.Now != 0 || h.Change != -2 {
		t.Fatalf("hr: %+v", h)
	}
	if tr.Systems[0].Name != "Payments" {
		t.Fatalf("most at risk first: %v", tr.Systems[0].Name)
	}
	code, b = do("GET", "/api/v1/ee/trends?days=30&format=csv", "", "")
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if code != 200 || lines[0] != "date,scope,owner,score,progress,at_risk,critical,quantum_vulnerable,owned" || len(lines) != 1+21*3 {
		t.Fatalf("csv: %d, %d lines: %s", code, len(lines), lines[0])
	}
	for _, bad := range []string{"0", "731", "x"} {
		if code, _ := do("GET", "/api/v1/ee/trends?days="+bad, "", ""); code != 400 {
			t.Errorf("days=%s: %d", bad, code)
		}
	}
}

// A7: the federal inventory (OMB M-23-02 fields) from the server.
func TestFederalInventoryRoute(t *testing.T) {
	_, hs := setup(t, Config{})
	seedScan(t, hs, "files-01")
	r, _ := http.NewRequest("POST", hs.URL+"/api/v1/ee/plan/owners", strings.NewReader("Application,Owner,Host name,FISMA ID,FIPS 199,HVA\nFile Server,Dana,files-01,AG-7,High,Yes\n"))
	r.Header.Set("Authorization", "Bearer "+admin)
	if resp, err := http.DefaultClient.Do(r); err != nil || resp.StatusCode != 200 {
		t.Fatalf("owners: %v %v", resp, err)
	}
	code, body := get(t, hs.URL+"/api/v1/ee/plan?format=federal")
	lines := strings.Split(strings.TrimSpace(body), "\n")
	if code != 200 || !strings.HasPrefix(lines[0], "Priority,Agency system ID (FISMA),System name,FIPS 199 impact,High Value Asset") ||
		len(lines) != 2 || !strings.HasPrefix(lines[1], "1,AG-7,File Server,high,yes,RSA,") {
		t.Fatalf("federal csv: %d\n%s", code, body)
	}
	code, body = get(t, hs.URL+"/api/v1/ee/plan?format=federal-summary")
	if code != 200 || !strings.Contains(body, `"systems":1`) || !strings.Contains(body, "1 rows: 1 instances") {
		t.Fatalf("summary: %d %s", code, body)
	}
	// The M-26-15 migration plan, one row per system.
	code, body = get(t, hs.URL+"/api/v1/ee/plan?format=federal-plan")
	lines = strings.Split(strings.TrimSpace(body), "\n")
	if code != 200 || !strings.HasPrefix(lines[0], "Priority,Agency system ID (FISMA),System name") || len(lines) != 2 ||
		!strings.HasPrefix(lines[1], "1,AG-7,File Server,high,yes,") || !strings.Contains(lines[1], "2030-12-31") {
		t.Fatalf("migration plan csv: %d\n%s", code, body)
	}
	code, body = get(t, hs.URL+"/api/v1/ee/plan?format=federal-plan-summary")
	if code != 200 || !strings.Contains(body, "1 systems:") {
		t.Fatalf("migration plan summary: %d %s", code, body)
	}
	if code, body := get(t, hs.URL+"/api/v1/audit"); code != 200 || !strings.Contains(body, "plan.export") {
		t.Fatal("export not audited")
	}
}

// Splunk's HTTP Event Collector: one JSON event per entry, "Splunk" token.
func TestAuditForwardSplunkHEC(t *testing.T) {
	var events []map[string]any
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Splunk hec-token" || r.URL.Path != "/services/collector/event" {
			w.WriteHeader(403)
			return
		}
		dec := json.NewDecoder(r.Body)
		for dec.More() {
			var ev map[string]any
			if err := dec.Decode(&ev); err != nil {
				w.WriteHeader(400)
				return
			}
			events = append(events, ev)
		}
		w.Write([]byte(`{"text":"Success","code":0}`))
	}))
	defer sink.Close()
	t.Setenv("HEC_TOKEN", "hec-token")
	s, hs := setup(t, Config{})
	seedScan(t, hs)
	f := &auditx.Forwarder{Server: s, Config: auditx.ForwardConfig{URL: sink.URL + "/services/collector/event", Format: "splunk-hec", TokenEnv: "HEC_TOKEN"}}
	n, err := f.FlushOnce(context.Background())
	if err != nil || n == 0 || len(events) != n {
		t.Fatalf("sent %d (%v), Splunk got %d", n, err, len(events))
	}
	ev := events[0]
	inner, _ := ev["event"].(map[string]any)
	if ev["sourcetype"] != "rewrap:audit" || ev["time"] == nil || inner["action"] == nil || inner["hash"] == nil {
		t.Errorf("event shape: %v", ev)
	}
}

// Microsoft Sentinel through the Logs Ingestion API: a client-credentials
// token, reused, and JSON arrays of rows in the custom table's columns.
func TestAuditForwardAzureMonitor(t *testing.T) {
	tokens, posts := 0, 0
	var rows []map[string]any
	az := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/tenant-1/oauth2/v2.0/token":
			r.ParseForm()
			if r.Form.Get("client_id") != "app-1" || r.Form.Get("client_secret") != "s3cret" || r.Form.Get("scope") != "https://monitor.azure.com//.default" || r.Form.Get("grant_type") != "client_credentials" {
				w.WriteHeader(401)
				return
			}
			tokens++
			w.Write([]byte(`{"access_token":"az-token","expires_in":3600,"token_type":"Bearer"}`))
		case strings.HasPrefix(r.URL.Path, "/dataCollectionRules/dcr-1/streams/Custom-RewrapAudit_CL"):
			if r.Header.Get("Authorization") != "Bearer az-token" || r.URL.Query().Get("api-version") == "" {
				w.WriteHeader(401)
				return
			}
			var batch []map[string]any
			if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
				w.WriteHeader(400)
				return
			}
			posts++
			rows = append(rows, batch...)
			w.WriteHeader(204)
		default:
			w.WriteHeader(404)
		}
	}))
	defer az.Close()
	t.Setenv("AZ_SECRET", "s3cret")
	s, hs := setup(t, Config{})
	seedScan(t, hs)
	cfg := auditx.ForwardConfig{URL: az.URL + "/dataCollectionRules/dcr-1/streams/Custom-RewrapAudit_CL?api-version=2023-01-01", Format: "azure-monitor",
		AzureTenantID: "tenant-1", AzureClientID: "app-1", ClientSecretEnv: "AZ_SECRET", AzureAuthority: az.URL}
	f := &auditx.Forwarder{Server: s, Config: cfg}
	n, err := f.FlushOnce(context.Background())
	if err != nil || n == 0 || len(rows) != n {
		t.Fatalf("sent %d (%v), Azure got %d", n, err, len(rows))
	}
	if rows[0]["TimeGenerated"] == nil || rows[0]["Action"] == nil || rows[0]["Hash"] == nil {
		t.Errorf("row shape: %v", rows[0])
	}
	s.Audit("tester", "manual.event", "", "")
	if n, err := f.FlushOnce(context.Background()); n != 1 || err != nil || tokens != 1 || posts != 2 {
		t.Errorf("second flush: %d %v; %d tokens, %d posts (the token is reused)", n, err, tokens, posts)
	}
	// Wrong credentials say what to check.
	t.Setenv("AZ_SECRET", "wrong")
	f2 := &auditx.Forwarder{Server: s, Config: cfg}
	s.Audit("tester", "manual.event", "", "")
	if _, err := f2.FlushOnce(context.Background()); err == nil || !strings.Contains(err.Error(), "client secret") {
		t.Errorf("bad secret: %v", err)
	}
}

func TestDrillRoutes(t *testing.T) {
	_, hs := setup(t, Config{})
	seedScan(t, hs)
	send := func(method, path, body string) (int, string) {
		req, _ := http.NewRequest(method, hs.URL+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+admin)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, _ := send("PUT", "/api/v1/ee/plan/config", `{"organization":"Example Corp","systems":[{"id":"archive","name":"Archive",
		"owner":"sec@example.com","classification":"restricted","patterns":["/data/"],"target_date":"2027-06-30"}]}`); code != 200 {
		t.Fatalf("plan config: %d", code)
	}
	code, body := get(t, hs.URL+"/api/v1/ee/drill/scenarios")
	if code != 200 || !strings.Contains(body, `"federal-2030"`) {
		t.Fatalf("scenarios: %d %s", code, body)
	}
	code, body = get(t, hs.URL+"/api/v1/ee/drill?scenario=quantum")
	var rep struct {
		Affected int `json:"affected"`
		Score    int `json:"score"`
		Items    []struct {
			System string `json:"system"`
			Path   string `json:"path"`
		} `json:"items"`
	}
	if code != 200 || json.Unmarshal([]byte(body), &rep) != nil || rep.Affected != 1 || len(rep.Items) != 1 ||
		rep.Items[0].System != "archive" || rep.Items[0].Path != "reencrypt" {
		t.Fatalf("drill: %d %s", code, body)
	}
	if code, body := get(t, hs.URL+"/api/v1/ee/drill?scenario=quantum&format=html"); code != 200 || !strings.Contains(body, "Example Corp") {
		t.Fatalf("html: %d", code)
	}
	if code, body := get(t, hs.URL+"/api/v1/ee/drill?scenario=quantum&format=csv"); code != 200 || !strings.HasPrefix(body, "system,") {
		t.Fatalf("csv: %d %s", code, body)
	}
	if code, body := get(t, hs.URL+"/api/v1/ee/drill?scenario=library-flaw"); code != 400 || !strings.Contains(body, "library") {
		t.Fatalf("missing parameter: %d %s", code, body)
	}
	if code, _ := get(t, hs.URL+"/api/v1/ee/drill?scenario=library-flaw&param.library=openssl"); code != 200 {
		t.Fatalf("with parameter: %d", code)
	}
	if code, _ := get(t, hs.URL+"/api/v1/ee/drill?scenario=nope"); code != 400 {
		t.Fatalf("unknown scenario: %d", code)
	}
	// Settings change the estimate; invalid ones are refused.
	if code, body := send("PUT", "/api/v1/ee/drill/settings", `{"window_days":7}`); code != 200 {
		t.Fatalf("settings: %d %s", code, body)
	}
	if code, _ := send("PUT", "/api/v1/ee/drill/settings", `{"window_days":-3}`); code != 400 {
		t.Fatalf("invalid settings accepted: %d", code)
	}
	// Saved runs make the trend.
	for i := 0; i < 2; i++ {
		if code, body := send("POST", "/api/v1/ee/drill/runs?scenario=quantum", ""); code != 200 {
			t.Fatalf("save run: %d %s", code, body)
		}
	}
	send("POST", "/api/v1/ee/drill/runs?scenario=legacy", "")
	code, body = get(t, hs.URL+"/api/v1/ee/drill/runs?scenario=quantum")
	var runs []struct {
		Scenario   string `json:"scenario"`
		WindowDays int    `json:"window_days"`
		By         string `json:"by"`
	}
	if code != 200 || json.Unmarshal([]byte(body), &runs) != nil || len(runs) != 2 || runs[0].WindowDays != 7 || runs[0].By == "" {
		t.Fatalf("runs: %d %s", code, body)
	}
	code, body = get(t, hs.URL+"/api/v1/audit")
	if code != 200 || !strings.Contains(body, `"drill.run"`) || !strings.Contains(body, `"drill.settings.update"`) {
		t.Fatalf("audit: %s", body)
	}
}

func TestDrillTicketsRoute(t *testing.T) {
	jf := &trackertest.Jira{Email: "bot@example.com", Token: "tok-drill", Project: "SEC"}
	fake := httptest.NewServer(jf)
	defer fake.Close()
	_, hs := setup(t, Config{})
	seedScan(t, hs)
	req := func(method, path, body string) (int, string) {
		r, _ := http.NewRequest(method, hs.URL+path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+admin)
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := req("POST", "/api/v1/ee/drill/tickets?scenario=quantum", ""); code != 400 || !strings.Contains(body, "Plan page") {
		t.Fatalf("without a tracker: %d %s", code, body)
	}
	req("PUT", "/api/v1/ee/plan/config", `{"systems":[{"id":"archive","name":"Archive","owner":"sec@example.com","patterns":["/data/"]}]}`)
	if code, body := req("PUT", "/api/v1/ee/tickets/settings", `{"tracker":"jira","url":"`+fake.URL+`","project":"SEC","email":"bot@example.com","token":"tok-drill"}`); code != 200 {
		t.Fatalf("tracker: %d %s", code, body)
	}
	code, body := req("POST", "/api/v1/ee/drill/tickets?scenario=quantum", "")
	if code != 200 || !strings.Contains(body, `"dry_run":true`) || !strings.Contains(body, `"kind":"create"`) || len(jf.Snapshot()) != 0 {
		t.Fatalf("preview: %d %s", code, body)
	}
	code, body = req("POST", "/api/v1/ee/drill/tickets?scenario=quantum&apply=true", "")
	issues := jf.Snapshot()
	if code != 200 || len(issues) != 1 || !strings.Contains(issues[0].Summary, "Crypto-agility drill (quantum): Archive") {
		t.Fatalf("apply: %d %s %+v", code, body, issues)
	}
	if code, body := req("POST", "/api/v1/ee/drill/tickets?scenario=quantum&apply=true", ""); code != 200 || strings.Contains(body, `"kind":"create"`) || len(jf.Snapshot()) != 1 {
		t.Fatalf("second apply: %d %s", code, body)
	}
	// The migration plan's own ticket sync is unaffected by drill tickets.
	if code, body := req("POST", "/api/v1/ee/tickets/sync?apply=true", "{}"); code != 200 || len(jf.Snapshot()) != 2 || !strings.Contains(body, `"key":"rewrap:archive"`) {
		t.Fatalf("plan sync: %d %s", code, body)
	}
	_, body = req("GET", "/api/v1/audit", "")
	if !strings.Contains(body, `"drill.tickets"`) {
		t.Fatal("drill tickets not audited")
	}
}

// Review SRV-12: a tenant administrator on a multi-tenant server cannot
// point the ticket tracker or alert webhooks at the provider's network.
func TestBrowserSettingsReachOnlyPublicAddressesForTenants(t *testing.T) {
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(500)
		w.Write([]byte(`{"errorMessages":["INTERNAL-ONLY-DATA"]}`))
	}))
	defer internal.Close()
	db, key := servertest.DB(t)
	s, err := server.New(server.Config{DBPath: db, AuditKeyFile: key, AdminToken: admin, PublicOutbound: true})
	if err != nil {
		t.Fatal(err)
	}
	exts, _ := Extensions(Config{})
	if err := s.Use(exts...); err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(s.Handler())
	defer func() { hs.Close(); s.Close() }()
	req := func(method, path, body string) (int, string) {
		r, _ := http.NewRequest(method, hs.URL+path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+admin)
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	port := internal.URL[strings.LastIndex(internal.URL, ":"):]
	for _, u := range []string{internal.URL, "http://localhost" + port, "https://10.0.0.5"} {
		body := fmt.Sprintf(`{"tracker":"jira","url":%q,"project":"sec","email":"bot@example.com","token":"x"}`, u)
		if code, out := req("POST", "/api/v1/ee/tickets/test", body); code != 400 || strings.Contains(out, "INTERNAL-ONLY-DATA") {
			t.Errorf("tracker test at %s: %d %s", u, code, out)
		}
		if code, _ := req("PUT", "/api/v1/ee/tickets/settings", body); code != 400 {
			t.Errorf("tracker saved at %s: %d", u, code)
		}
		if code, _ := req("PUT", "/api/v1/ee/agentwatch/alerts", fmt.Sprintf(`{"webhook_url":%q}`, u)); code != 400 {
			t.Errorf("alert webhook saved at %s: %d", u, code)
		}
	}
}

// Review UI-4: a scan imported through the API with algorithm names only
// counted on the Plan page but dropped out of the drill. The server now
// classifies the names on import, so both agree.
func TestDrillCountsImportedNames(t *testing.T) {
	_, hs := setup(t, Config{})
	send := func(method, path, body string) (int, string) {
		req, _ := http.NewRequest(method, hs.URL+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+admin)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := send("POST", "/api/v1/scans/import", `{"source":"/srv/app","findings":[
		{"location":"/srv/app/server.key","format":"Private key","algorithms":[{"name":"RSA-2048"}]},
		{"location":"/srv/app/ca.pem","format":"X.509 certificate","algorithms":[{"name":"ECDSA-P256"}]},
		{"location":"/srv/app/data.enc","format":"Ciphertext","algorithms":[{"name":"AES-256-GCM"}]}]}`); code != 201 {
		t.Fatalf("import: %d %s", code, body)
	}
	if code, _ := send("PUT", "/api/v1/ee/plan/config", `{"organization":"Example Corp","systems":[{"id":"app","name":"App",
		"owner":"sec@example.com","classification":"confidential","patterns":["/srv/app/"]}]}`); code != 200 {
		t.Fatalf("plan config: %d", code)
	}
	code, body := get(t, hs.URL+"/api/v1/inventory")
	var inv []struct {
		Location          string `json:"location"`
		QuantumVulnerable bool   `json:"quantum_vulnerable"`
		Algorithms        []struct {
			Kind              string `json:"kind"`
			QuantumVulnerable bool   `json:"quantum_vulnerable"`
		} `json:"algorithms"`
	}
	if code != 200 || json.Unmarshal([]byte(body), &inv) != nil || len(inv) != 3 {
		t.Fatalf("inventory: %d %s", code, body)
	}
	qv := 0
	for _, f := range inv {
		if f.Algorithms[0].Kind == "" {
			t.Fatalf("%s: algorithm left unclassified", f.Location)
		}
		if f.QuantumVulnerable != f.Algorithms[0].QuantumVulnerable {
			t.Fatalf("%s: finding and algorithm disagree", f.Location)
		}
		if f.QuantumVulnerable {
			qv++
		}
	}
	if qv != 2 {
		t.Fatalf("%d quantum-vulnerable findings, want 2 (RSA and ECDSA, not AES)", qv)
	}
	code, body = get(t, hs.URL+"/api/v1/ee/drill?scenario=quantum")
	var rep struct {
		Affected int `json:"affected"`
	}
	if code != 200 || json.Unmarshal([]byte(body), &rep) != nil || rep.Affected == 0 {
		t.Fatalf("drill leaves out the imported findings: %d %s", code, body)
	}
}

// Review UI-5: the drill named the organization from the planning file
// only, the Plan page from the planning file or else the setup guide, so
// with no name in the planning file they disagreed. Both now use one name.
func TestOneOrganizationName(t *testing.T) {
	_, hs := setup(t, Config{})
	seedScan(t, hs)
	send := func(method, path, body string) {
		req, _ := http.NewRequest(method, hs.URL+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+admin)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("%s %s: %d", method, path, resp.StatusCode)
		}
	}
	names := func() (planName, drillName string) {
		var pl, dr struct {
			Organization string `json:"organization"`
		}
		_, b := get(t, hs.URL+"/api/v1/ee/plan")
		json.Unmarshal([]byte(b), &pl)
		_, b = get(t, hs.URL+"/api/v1/ee/drill?scenario=quantum")
		json.Unmarshal([]byte(b), &dr)
		return pl.Organization, dr.Organization
	}
	send("PUT", "/api/v1/setup", `{"org_name":"Setup Co"}`)
	send("PUT", "/api/v1/ee/plan/config", `{"systems":[{"id":"archive","name":"Archive","owner":"sec@example.com","patterns":["/data/"]}]}`)
	if p, d := names(); p != "Setup Co" || d != "Setup Co" {
		t.Fatalf("no name in the planning file: plan %q, drill %q, want the setup guide's on both", p, d)
	}
	if _, b := get(t, hs.URL+"/api/v1/ee/drill?scenario=quantum&format=html"); !strings.Contains(b, "Setup Co") {
		t.Fatal("drill report lacks the setup guide's name")
	}
	send("PUT", "/api/v1/ee/plan/config", `{"organization":"File Co","systems":[{"id":"archive","name":"Archive","owner":"sec@example.com","patterns":["/data/"]}]}`)
	if p, d := names(); p != "File Co" || d != "File Co" {
		t.Fatalf("named in the planning file: plan %q, drill %q, want %q on both", p, d, "File Co")
	}
}
