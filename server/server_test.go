package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/miteshpant/rewrap/pkg/netscan"
	"github.com/miteshpant/rewrap/server/servertest"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/migrate"
	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/server/api"
)

const admin = "admin-test-token"

type harness struct {
	t   *testing.T
	s   *Server
	srv *httptest.Server
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	db, key := servertest.DB(t)
	s, err := New(Config{DBPath: db, AuditKeyFile: key, AdminToken: admin})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(func() { srv.Close(); s.Close() })
	return &harness{t, s, srv}
}

func (h *harness) do(method, path, token string, body any) (int, []byte) {
	h.t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, h.srv.URL+path, r)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func (h *harness) json(method, path, token string, body, out any, want int) {
	h.t.Helper()
	code, b := h.do(method, path, token, body)
	if code != want {
		h.t.Fatalf("%s %s: status %d, want %d: %s", method, path, code, want, b)
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			h.t.Fatalf("%s %s: %v: %s", method, path, err, b)
		}
	}
}

func (h *harness) agent(name string, sources []string, canMigrate bool) (string, string) {
	var a api.AgentCreated
	h.json("POST", "/api/v1/agents", admin, map[string]string{"name": name}, &a, 201)
	h.json("POST", "/api/v1/agent/heartbeat", a.Token, api.Heartbeat{Version: "test", Sources: sources, CanMigrate: canMigrate}, nil, 200)
	return a.ID, a.Token
}

func sampleScan(location string, risk algo.Risk) *scan.Result {
	return &scan.Result{
		Tool: "rewrap", Version: "test", Source: location, Score: 40,
		Started: time.Now().UTC(), Finished: time.Now().UTC(), Secrecy: 10,
		Summary: scan.Summary{Objects: 10, Findings: 2, QuantumVulnerable: 1,
			ByRisk: map[string]int{risk.String(): 1, "none": 1}, ByFormat: map[string]int{"OpenPGP message": 1, "RWP": 1}, ByMigrate: map[string]int{"rewrap": 1}},
		Findings: []scan.Finding{
			{Location: location + "/a.gpg", Format: "OpenPGP message", Risk: risk, QuantumVulnerable: true, Algorithms: []algo.Info{algo.Classify("RSA")}},
			{Location: location + "/b.rwp", Format: "RWP", Risk: algo.RiskNone, Algorithms: []algo.Info{algo.Classify("X25519MLKEM768")}},
		},
	}
}

func TestHealthAndUI(t *testing.T) {
	h := newHarness(t)
	if code, _ := h.do("GET", "/healthz", "", nil); code != 200 {
		t.Fatalf("healthz %d", code)
	}
	code, b := h.do("GET", "/", "", nil)
	if code != 200 || !bytes.Contains(b, []byte("Rewrap")) {
		t.Fatalf("UI index: %d", code)
	}
	if code, _ := h.do("GET", "/app.js", "", nil); code != 200 {
		t.Fatalf("UI asset: %d", code)
	}
}

func TestAuth(t *testing.T) {
	h := newHarness(t)
	if code, _ := h.do("GET", "/api/v1/overview", "", nil); code != 401 {
		t.Fatalf("no token: %d", code)
	}
	if code, _ := h.do("GET", "/api/v1/overview", "wrong", nil); code != 401 {
		t.Fatalf("bad token: %d", code)
	}
	var me api.Principal
	h.json("GET", "/api/v1/me", admin, nil, &me, 200)
	if me.Role != api.RoleAdmin {
		t.Fatalf("me = %+v", me)
	}
	_, agentTok := h.agent("a1", nil, false)
	if code, _ := h.do("GET", "/api/v1/overview", agentTok, nil); code != 403 {
		t.Fatalf("agent token on user API: %d", code)
	}
	if code, _ := h.do("POST", "/api/v1/agent/jobs/claim", admin, nil); code != 403 {
		t.Fatalf("admin token on agent API: %d", code)
	}
}

func TestGeneratedAdminToken(t *testing.T) {
	path, key := servertest.DB(t)
	s, err := New(Config{DBPath: path, AuditKeyFile: key})
	if err != nil {
		t.Fatal(err)
	}
	tok := s.GeneratedAdminToken()
	s.Close()
	if !strings.HasPrefix(tok, "rwu_") {
		t.Fatalf("generated token %q", tok)
	}
	// Restarting keeps the same token valid and does not print a new one.
	s2, _ := New(Config{DBPath: path, AuditKeyFile: key})
	defer s2.Close()
	if s2.GeneratedAdminToken() != "" {
		t.Fatal("token regenerated on restart")
	}
	srv := httptest.NewServer(s2.Handler())
	defer srv.Close()
	req, _ := http.NewRequest("GET", srv.URL+"/api/v1/me", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, _ := http.DefaultClient.Do(req)
	if resp.StatusCode != 200 {
		t.Fatalf("persisted token rejected: %d", resp.StatusCode)
	}
}

func TestScanJobLifecycle(t *testing.T) {
	h := newHarness(t)
	agentID, agentTok := h.agent("backup-host", []string{"/data/backups"}, false)

	var job api.Job
	h.json("POST", "/api/v1/jobs", admin, api.JobRequest{Kind: api.JobScan, AgentID: agentID, Location: "/data/backups/2019", SecrecyYears: 25}, &job, 201)
	if job.Status != api.StatusQueued {
		t.Fatalf("job %+v", job)
	}

	var claimed api.Job
	h.json("POST", "/api/v1/agent/jobs/claim", agentTok, nil, &claimed, 200)
	if claimed.ID != job.ID || claimed.SecrecyYears != 25 {
		t.Fatalf("claimed %+v", claimed)
	}
	if code, _ := h.do("POST", "/api/v1/agent/jobs/claim", agentTok, nil); code != 204 {
		t.Fatalf("second claim: %d", code)
	}

	res := sampleScan("/data/backups/2019", algo.RiskCritical)
	h.json("POST", "/api/v1/agent/jobs/"+job.ID+"/complete", agentTok, api.Completion{Status: api.StatusDone, Scan: res}, nil, 200)

	var jobs []api.Job
	h.json("GET", "/api/v1/jobs", admin, nil, &jobs, 200)
	if len(jobs) != 1 || jobs[0].Status != api.StatusDone {
		t.Fatalf("jobs %+v", jobs)
	}
	var scans []api.ScanSummary
	h.json("GET", "/api/v1/scans", admin, nil, &scans, 200)
	if len(scans) != 1 || scans[0].Score != scan.Score(scan.Summary{ByRisk: map[string]int{"critical": 1, "none": 1}}) || scans[0].Score == 40 || scans[0].Critical != 1 || scans[0].Location != "/data/backups/2019" {
		t.Fatalf("scans %+v", scans)
	}
	var ov api.Overview
	h.json("GET", "/api/v1/overview", admin, nil, &ov, 200)
	if !strings.HasPrefix(ov.ScoreReason, "Held below 40 by 1 critical finding") {
		t.Fatalf("overview score reason %q", ov.ScoreReason)
	}
	// One of two findings is already safe (RWP with ML-KEM): 50% progress,
	// even though the critical finding holds the score low.
	if ov.Progress != 50 {
		t.Fatalf("overview progress %d, want 50", ov.Progress)
	}
	if ov.Sources != 1 || ov.Findings != 2 || ov.QuantumVulnerable != 1 || ov.ByRisk["critical"] != 1 || ov.Score != scan.Score(scan.Summary{ByRisk: map[string]int{"critical": 1}}) || ov.AgentsOnline != 1 || ov.Assessment != "complete" {
		t.Fatalf("overview %+v", ov)
	}
	var inv []scan.Finding
	h.json("GET", "/api/v1/inventory?risk=high", admin, nil, &inv, 200)
	if len(inv) != 1 || inv[0].Format != "OpenPGP message" {
		t.Fatalf("inventory risk filter: %+v", inv)
	}
	h.json("GET", "/api/v1/inventory?q=b.rwp", admin, nil, &inv, 200)
	if len(inv) != 1 || inv[0].Format != "RWP" {
		t.Fatalf("inventory search: %+v", inv)
	}

	code, b := h.do("GET", "/api/v1/scans/"+scans[0].ID+"/report?format=html", admin, nil)
	if code != 200 || !bytes.Contains(b, []byte("Quantum Exposure Report")) {
		t.Fatalf("html report: %d", code)
	}
	// The agent cannot complete the job twice.
	if code, _ := h.do("POST", "/api/v1/agent/jobs/"+job.ID+"/complete", agentTok, api.Completion{Status: api.StatusDone}); code != 409 {
		t.Fatalf("double completion: %d", code)
	}
}

func TestLatestScanPerSourceWins(t *testing.T) {
	h := newHarness(t)
	agentID, tok := h.agent("a", []string{"/d"}, false)
	for _, risk := range []algo.Risk{algo.RiskCritical, algo.RiskLow} {
		var job api.Job
		h.json("POST", "/api/v1/jobs", admin, api.JobRequest{Kind: api.JobScan, AgentID: agentID, Location: "/d"}, &job, 201)
		h.json("POST", "/api/v1/agent/jobs/claim", tok, nil, nil, 200)
		h.json("POST", "/api/v1/agent/jobs/"+job.ID+"/complete", tok, api.Completion{Status: api.StatusDone, Scan: sampleScan("/d", risk)}, nil, 200)
	}
	var ov api.Overview
	h.json("GET", "/api/v1/overview", admin, nil, &ov, 200)
	if ov.ByRisk["critical"] != 0 || ov.ByRisk["low"] != 1 {
		t.Fatalf("overview should use the latest scan: %+v", ov.ByRisk)
	}
	if len(ov.Trend) != 2 {
		t.Fatalf("trend should keep history: %+v", ov.Trend)
	}
}

func TestJobValidation(t *testing.T) {
	h := newHarness(t)
	agentID, _ := h.agent("a", []string{"/data", "s3://bucket/prod"}, false)
	cases := []struct {
		req  api.JobRequest
		want int
	}{
		{api.JobRequest{Kind: api.JobScan, AgentID: agentID, Location: "/etc"}, 400},                          // outside the agent's sources
		{api.JobRequest{Kind: api.JobScan, AgentID: agentID, Location: "/database"}, 400},                     // prefix trick
		{api.JobRequest{Kind: api.JobScan, AgentID: agentID, Location: "s3://bucket/prod/x"}, 201},            // inside
		{api.JobRequest{Kind: api.JobMigrate, AgentID: agentID, Location: "/data", Policy: "pq-hybrid"}, 400}, // agent cannot migrate
		{api.JobRequest{Kind: api.JobPlan, AgentID: agentID, Location: "/data", Policy: "nope"}, 400},         // unknown policy
		{api.JobRequest{Kind: "delete", AgentID: agentID, Location: "/data"}, 400},
		{api.JobRequest{Kind: api.JobScan, AgentID: "missing", Location: "/data"}, 404},
	}
	for i, c := range cases {
		if code, b := h.do("POST", "/api/v1/jobs", admin, c.req); code != c.want {
			t.Errorf("case %d: %d, want %d: %s", i, code, c.want, b)
		}
	}
}

func TestMigrateJobAndCancel(t *testing.T) {
	h := newHarness(t)
	agentID, tok := h.agent("m", []string{"/data"}, true)
	var job api.Job
	h.json("POST", "/api/v1/jobs", admin, api.JobRequest{Kind: api.JobMigrate, AgentID: agentID, Location: "/data", Policy: "pq-hybrid"}, &job, 201)
	h.json("POST", "/api/v1/jobs/"+job.ID+"/cancel", admin, nil, nil, 200)
	if code, _ := h.do("POST", "/api/v1/agent/jobs/claim", tok, nil); code != 204 {
		t.Fatalf("cancelled job was handed out: %d", code)
	}
}

func TestPolicies(t *testing.T) {
	h := newHarness(t)
	var ps struct {
		Default  string
		Policies []struct{ Name, KEM string }
	}
	h.json("GET", "/api/v1/policies", admin, nil, &ps, 200)
	if ps.Default != "pq-hybrid" {
		t.Fatalf("default policies %+v", ps)
	}
	bad := map[string]any{"policies": []map[string]any{{"name": "x", "kem": "RSA"}}}
	if code, _ := h.do("PUT", "/api/v1/policies", admin, bad); code != 400 {
		t.Fatalf("invalid policy accepted: %d", code)
	}
	good := map[string]any{"default": "phi", "policies": []map[string]any{{"name": "phi", "kem": "X25519MLKEM768", "secrecy_years": 30}}}
	h.json("PUT", "/api/v1/policies", admin, good, nil, 200)
	_, tok := h.agent("a", nil, false)
	h.json("GET", "/api/v1/agent/policies", tok, nil, &ps, 200)
	if ps.Default != "phi" {
		t.Fatalf("agent sees %+v", ps)
	}
}

func TestAuditChain(t *testing.T) {
	h := newHarness(t)
	h.agent("a", nil, false)
	h.json("PUT", "/api/v1/policies", admin, map[string]any{"policies": []any{}}, nil, 200)
	var entries []api.AuditEntry
	h.json("GET", "/api/v1/audit", admin, nil, &entries, 200)
	if len(entries) < 2 {
		t.Fatalf("audit entries %+v", entries)
	}
	actions := fmt.Sprint(entries)
	if !strings.Contains(actions, "agent.create") || !strings.Contains(actions, "policies.update") {
		t.Fatalf("missing actions: %s", actions)
	}
	if ok, bad, err := h.s.VerifyAudit(); !ok || err != nil {
		t.Fatalf("fresh chain invalid at %d: %v", bad, err)
	}
	// Tampering with a stored entry breaks the chain.
	h.s.db.Exec(`UPDATE audit SET actor = 'mallory' WHERE seq = 1`)
	if ok, bad, _ := h.s.VerifyAudit(); ok || bad != 1 {
		t.Fatalf("tampering not detected (ok=%v bad=%d)", ok, bad)
	}
}

func TestAgentDelete(t *testing.T) {
	h := newHarness(t)
	id, tok := h.agent("gone", nil, false)
	h.json("DELETE", "/api/v1/agents/"+id, admin, nil, nil, 200)
	if code, _ := h.do("POST", "/api/v1/agent/heartbeat", tok, api.Heartbeat{}); code != 401 {
		t.Fatalf("deleted agent still authenticates: %d", code)
	}
}

func TestImportScan(t *testing.T) {
	h := newHarness(t)
	res := scan.Result{Tool: "rewrap", Source: "ghcr.io/example/app:1.0", Finished: time.Now().UTC(), Score: 25,
		Summary:  scan.Summary{Findings: 1, QuantumVulnerable: 1, ByRisk: map[string]int{"high": 1}},
		Findings: []scan.Finding{{Location: "ghcr.io/example/app:1.0!usr/lib/libssl.so.3", Format: "Cryptographic library", Risk: algo.RiskHigh, QuantumVulnerable: true}}}
	var out map[string]string
	h.json("POST", "/api/v1/scans/import", admin, res, &out, 201)
	if out["id"] == "" {
		t.Fatalf("no scan id: %v", out)
	}
	var inv []scan.Finding
	h.json("GET", "/api/v1/inventory?q=libssl", admin, nil, &inv, 200)
	if len(inv) != 1 {
		t.Fatalf("imported finding not in the inventory: %+v", inv)
	}
	// TR-25: the audit entry says "1 finding", not "1 findings".
	var entries []api.AuditEntry
	h.json("GET", "/api/v1/audit", admin, nil, &entries, 200)
	if a := fmt.Sprint(entries); !strings.Contains(a, "1 finding") || strings.Contains(a, "1 findings") {
		t.Fatalf("audit: %s", a)
	}
	// Source is required, and importing is not for viewers or agents.
	h.json("POST", "/api/v1/scans/import", admin, scan.Result{}, nil, 400)
}

func TestOverviewIsHonest(t *testing.T) {
	h := newHarness(t)
	var ov api.Overview
	h.json("GET", "/api/v1/overview", admin, nil, &ov, 200)
	if ov.Assessment != scan.AssessmentNone || ov.Score != 0 {
		t.Fatalf("nothing scanned: assessment %q score %d", ov.Assessment, ov.Score)
	}
	risky := sampleScan("/a", algo.RiskCritical)
	h.json("POST", "/api/v1/scans/import", admin, risky, nil, 201)
	h.json("GET", "/api/v1/overview", admin, nil, &ov, 200)
	alone := ov.Score

	clean := sampleScan("/b", algo.RiskNone)
	clean.Summary = scan.Summary{Objects: 1000, Findings: 1000, ByRisk: map[string]int{"none": 1000}}
	clean.Findings = nil
	h.json("POST", "/api/v1/scans/import", admin, clean, nil, 201)
	h.json("GET", "/api/v1/overview", admin, nil, &ov, 200)
	if ov.Score != alone || ov.Score >= 40 {
		t.Fatalf("a clean source diluted the overall score: %d alone, %d with 1000 harmless findings", alone, ov.Score)
	}

	partial := sampleScan("/c", algo.RiskNone)
	partial.Summary.Errors = 3
	h.json("POST", "/api/v1/scans/import", admin, partial, nil, 201)
	h.json("GET", "/api/v1/overview", admin, nil, &ov, 200)
	if ov.Assessment != scan.AssessmentPartial || ov.Errors != 3 {
		t.Fatalf("errors in a source: assessment %q errors %d", ov.Assessment, ov.Errors)
	}
	var scans []api.ScanSummary
	h.json("GET", "/api/v1/scans", admin, nil, &scans, 200)
	for _, x := range scans {
		if x.Location == "/c" && (x.Assessment != scan.AssessmentPartial || x.Errors != 3) {
			t.Fatalf("scan summary %+v", x)
		}
	}
}

func TestHeartbeatSourcesAreRedacted(t *testing.T) {
	h := newHarness(t)
	_, tok := h.agent("db-host", []string{"postgres://scanner:s3cret@db/app?sslmode=require&password=two"}, false)
	_ = tok
	var agents []api.Agent
	h.json("GET", "/api/v1/agents", admin, nil, &agents, 200)
	if len(agents) != 1 || strings.Contains(strings.Join(agents[0].Sources, " "), "s3cret") || strings.Contains(strings.Join(agents[0].Sources, " "), "two") {
		t.Fatalf("credentials stored from a heartbeat: %v", agents[0].Sources)
	}
}

func TestScanEvidenceCannotBeForged(t *testing.T) {
	h := newHarness(t)
	forged := sampleScan("/data", algo.RiskCritical)
	forged.Score = 100
	forged.Summary = scan.Summary{Objects: 2, Findings: 0, ByRisk: map[string]int{}}
	forged.Finished = time.Date(2999, 1, 1, 0, 0, 0, 0, time.UTC)
	h.json("POST", "/api/v1/scans/import", admin, forged, nil, 201)

	var scans []api.ScanSummary
	h.json("GET", "/api/v1/scans", admin, nil, &scans, 200)
	x := scans[0]
	if x.Score >= 40 || x.Critical != 1 || x.Findings != 2 || x.QuantumVulnerable != 1 {
		t.Fatalf("server kept a forged summary: %+v", x)
	}
	if x.Finished.After(time.Now().Add(time.Minute)) {
		t.Fatalf("server kept a future timestamp: %v", x.Finished)
	}

	// A newer honest scan of the same source wins.
	honest := sampleScan("/data", algo.RiskNone)
	h.json("POST", "/api/v1/scans/import", admin, honest, nil, 201)
	var ov api.Overview
	h.json("GET", "/api/v1/overview", admin, nil, &ov, 200)
	if ov.ByRisk["critical"] != 0 {
		t.Fatalf("an old scan pinned with a future date still shadows the newer one: %+v", ov.ByRisk)
	}

	// Findings counted but not listed (for example --min-risk) make the
	// evidence partial: compliance would otherwise pass on what was filtered.
	filtered := sampleScan("/filtered", algo.RiskHigh)
	filtered.Summary.Findings = 50
	h.json("POST", "/api/v1/scans/import", admin, filtered, nil, 201)
	h.json("GET", "/api/v1/scans", admin, nil, &scans, 200)
	for _, s := range scans {
		if s.Location == "/filtered" && s.Assessment != scan.AssessmentPartial {
			t.Fatalf("filtered upload not marked partial: %+v", s)
		}
	}
}

func TestAuditTailTruncationIsDetected(t *testing.T) {
	h := newHarness(t)
	for i := 0; i < 5; i++ {
		h.s.Audit("alice <u1>", "x", "t", fmt.Sprint(i))
	}
	if ok, _, _ := h.s.VerifyAudit(); !ok {
		t.Fatal("fresh chain invalid")
	}
	h.s.DB().Exec(`DELETE FROM audit WHERE seq = (SELECT MAX(seq) FROM audit)`)
	if ok, _, _ := h.s.VerifyAudit(); ok {
		t.Fatal("deleting the newest entry went undetected")
	}
}

func TestAuditFieldsCannotShift(t *testing.T) {
	a := auditHashV2("p", 1, "ts", "actor", "act", "tar\nget", "details")
	b := auditHashV2("p", 1, "ts", "actor", "act", "tar", "get\ndetails")
	if a == b {
		t.Fatal("moving text between fields keeps the hash")
	}
}

func TestAuditFailureIsVisible(t *testing.T) {
	h := newHarness(t)
	h.s.DB().Exec(`DROP TABLE audit`)
	h.s.Audit("alice", "x", "", "")
	code, b := h.do("GET", "/healthz", "", nil)
	if code != 503 || !bytes.Contains(b, []byte("audit")) {
		t.Fatalf("health with a broken audit log: %d %s", code, b)
	}
}

func TestAuditActorIncludesID(t *testing.T) {
	h := newHarness(t)
	var a api.AgentCreated
	h.json("POST", "/api/v1/agents", admin, map[string]string{"name": "x"}, &a, 201)
	var entries []api.AuditEntry
	h.json("GET", "/api/v1/audit", admin, nil, &entries, 200)
	last := entries[len(entries)-1]
	if !strings.Contains(last.Actor, "<") {
		t.Fatalf("audit actor is a display name only: %q", last.Actor)
	}
}

func TestBootstrapAdminTokenCanBeDisabled(t *testing.T) {
	path, key := servertest.DB(t)
	s, _ := New(Config{DBPath: path, AuditKeyFile: key, AdminToken: "boot"})
	s.Close()
	s, err := New(Config{DBPath: path, AuditKeyFile: key, DisableAdminToken: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	req, _ := http.NewRequest("GET", srv.URL+"/api/v1/me", nil)
	req.Header.Set("Authorization", "Bearer boot")
	resp, _ := http.DefaultClient.Do(req)
	if resp.StatusCode != 401 {
		t.Fatalf("disabled bootstrap token still works: %d", resp.StatusCode)
	}
	if s.GeneratedAdminToken() != "" {
		t.Fatal("a new admin token was generated although it is disabled")
	}
}

func TestReadAuditIsDeduplicated(t *testing.T) {
	h := newHarness(t)
	p := &api.Principal{ID: "u1", Name: "viewer"}
	for i := 0; i < 50; i++ {
		h.s.AuditRead(p, "compliance.report", "nist-pqc")
	}
	var n int
	h.s.DB().QueryRow(`SELECT COUNT(*) FROM audit WHERE action = 'compliance.report'`).Scan(&n)
	if n != 1 {
		t.Fatalf("50 identical reads within a minute wrote %d audit entries", n)
	}
}

func TestLostAgentJobsAreRequeuedThenFailed(t *testing.T) {
	h := newHarness(t)
	agentID, tok := h.agent("a", []string{"/data"}, false)
	var job api.Job
	h.json("POST", "/api/v1/jobs", admin, api.JobRequest{Kind: api.JobScan, AgentID: agentID, Location: "/data"}, &job, 201)
	for attempt := 1; attempt <= MaxJobAttempts; attempt++ {
		var claimed api.Job
		h.json("POST", "/api/v1/agent/jobs/claim", tok, nil, &claimed, 200)
		if claimed.ID != job.ID {
			t.Fatalf("attempt %d: claimed %q", attempt, claimed.ID)
		}
		// The agent dies: its lease runs out.
		h.s.SweepJobs(time.Now().Add(JobLease + time.Minute))
	}
	got, _ := h.s.job(job.ID)
	if got.Status != api.StatusFailed || !strings.Contains(got.Error, "stopped responding") {
		t.Fatalf("job after %d lost leases: %+v", MaxJobAttempts, got)
	}
}

func TestHeartbeatRenewsLeaseAndCarriesCancellation(t *testing.T) {
	h := newHarness(t)
	agentID, tok := h.agent("a", []string{"/data"}, false)
	var job api.Job
	h.json("POST", "/api/v1/jobs", admin, api.JobRequest{Kind: api.JobScan, AgentID: agentID, Location: "/data"}, &job, 201)
	h.json("POST", "/api/v1/agent/jobs/claim", tok, nil, &job, 200)

	// A long job: the agent keeps renewing; sweeping just after the
	// original lease must not take the job away.
	var hb api.HeartbeatResponse
	h.json("POST", "/api/v1/agent/heartbeat", tok, api.Heartbeat{Sources: []string{"/data"}, Running: []string{job.ID}}, &hb, 200)
	h.s.SweepJobs(time.Now().Add(JobLease - time.Second))
	if got, _ := h.s.job(job.ID); got.Status != api.StatusRunning {
		t.Fatalf("renewed job taken away: %+v", got)
	}

	// Cancelling a running job is accepted and delivered to the agent.
	code, _ := h.do("POST", "/api/v1/jobs/"+job.ID+"/cancel", admin, nil)
	if code != 202 {
		t.Fatalf("cancel running job: %d", code)
	}
	h.json("POST", "/api/v1/agent/heartbeat", tok, api.Heartbeat{Sources: []string{"/data"}, Running: []string{job.ID}}, &hb, 200)
	if len(hb.Cancel) != 1 || hb.Cancel[0] != job.ID {
		t.Fatalf("heartbeat response does not carry the cancellation: %+v", hb)
	}
	h.json("POST", "/api/v1/agent/jobs/"+job.ID+"/complete", tok, api.Completion{Status: api.StatusFailed, Error: "cancelled"}, nil, 200)
	if got, _ := h.s.job(job.ID); got.Status != api.StatusCancelled {
		t.Fatalf("cancelled job ended as %q", got.Status)
	}
}

func TestCountsCanBeRaisedNotLowered(t *testing.T) {
	h := newHarness(t)
	res := sampleScan("/x", algo.RiskCritical)
	res.Summary.Findings, res.Summary.ByRisk = 500, map[string]int{"critical": 400, "none": 100} // more than listed
	h.json("POST", "/api/v1/scans/import", admin, res, nil, 201)
	low := sampleScan("/y", algo.RiskCritical)
	low.Summary.Findings, low.Summary.ByRisk = 1, map[string]int{"none": 1} // fewer than listed: ignored
	h.json("POST", "/api/v1/scans/import", admin, low, nil, 201)
	var scans []api.ScanSummary
	h.json("GET", "/api/v1/scans", admin, nil, &scans, 200)
	for _, s := range scans {
		switch s.Location {
		case "/x":
			if s.Findings != 500 || s.Critical != 400 || s.Assessment != "partial" {
				t.Fatalf("claimed counts above the listing were lost: %+v", s)
			}
		case "/y":
			if s.Findings != 2 || s.Critical != 1 {
				t.Fatalf("claimed counts below the listing were trusted: %+v", s)
			}
		}
	}
}

func TestOverviewUsesSummariesNotFullResults(t *testing.T) {
	h := newHarness(t)
	h.json("POST", "/api/v1/scans/import", admin, sampleScan("/a", algo.RiskCritical), nil, 201)
	// If the overview parsed full results, this would break it.
	h.s.DB().Exec(`UPDATE scans SET result = '{"findings": "not parsed"}'`)
	var ov api.Overview
	h.json("GET", "/api/v1/overview", admin, nil, &ov, 200)
	if ov.Findings != 2 || ov.ByRisk["critical"] != 1 || ov.ByFormat["OpenPGP message"] != 1 {
		t.Fatalf("overview from summaries: %+v", ov)
	}
}

func TestTrendShowsNewestScans(t *testing.T) {
	h := newHarness(t)
	base := time.Now().Add(-2000 * time.Hour).UTC()
	for i := 0; i < 1500; i++ {
		h.s.DB().Exec(`INSERT INTO scans(id, agent_id, location, finished, score, objects, findings, qv, critical, high, result) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
			fmt.Sprintf("s%d", i), "import", "/a", base.Add(time.Duration(i)*time.Hour).Format(time.RFC3339Nano), 50, 1, 1, 0, 0, 0, "{}")
	}
	var ov api.Overview
	h.json("GET", "/api/v1/overview", admin, nil, &ov, 200)
	last := ov.Trend[len(ov.Trend)-1].Time
	if want := base.Add(1499 * time.Hour); !last.Equal(want) {
		t.Fatalf("trend ends at %v, newest scan is %v", last, want)
	}
}

func TestJobListDoesNotParseReports(t *testing.T) {
	h := newHarness(t)
	agentID, tok := h.agent("a", []string{"/data"}, true)
	var job api.Job
	h.json("POST", "/api/v1/jobs", admin, api.JobRequest{Kind: api.JobPlan, AgentID: agentID, Location: "/data", Policy: "pq-hybrid"}, &job, 201)
	h.json("POST", "/api/v1/agent/jobs/claim", tok, nil, &job, 200)
	h.json("POST", "/api/v1/agent/jobs/"+job.ID+"/complete", tok, api.Completion{Status: api.StatusDone,
		Migration: &migrate.Report{Counts: map[string]int{"planned": 7}}}, nil, 200)
	h.s.DB().Exec(`UPDATE jobs SET result = 'not json'`)
	var jobs []api.Job
	h.json("GET", "/api/v1/jobs", admin, nil, &jobs, 200)
	if jobs[0].Counts["planned"] != 7 {
		t.Fatalf("counts: %+v", jobs[0].Counts)
	}
}

func TestOldScansArePruned(t *testing.T) {
	h := newHarness(t)
	h.s.cfg.KeepScans = 3
	for i := 0; i < 6; i++ {
		h.json("POST", "/api/v1/scans/import", admin, sampleScan("/a", algo.RiskHigh), nil, 201)
	}
	h.json("POST", "/api/v1/scans/import", admin, sampleScan("/b", algo.RiskHigh), nil, 201)
	var n, nb int
	h.s.DB().QueryRow(`SELECT COUNT(*) FROM scans WHERE location = '/a'`).Scan(&n)
	h.s.DB().QueryRow(`SELECT COUNT(*) FROM scans WHERE location = '/b'`).Scan(&nb)
	if n != 3 || nb != 1 {
		t.Fatalf("kept %d scans of /a and %d of /b", n, nb)
	}
}

// The inventory is served from the findings index, not by parsing every
// latest scan's full result on each request.
func TestInventoryUsesFindingsIndex(t *testing.T) {
	h := newHarness(t)
	h.json("POST", "/api/v1/scans/import", admin, sampleScan("/a", algo.RiskCritical), nil, 201)
	h.json("POST", "/api/v1/scans/import", admin, sampleScan("/b", algo.RiskHigh), nil, 201)
	h.s.DB().Exec(`UPDATE scans SET result = '{"findings": "not parsed"}'`)
	var inv []scan.Finding
	h.json("GET", "/api/v1/inventory", admin, nil, &inv, 200)
	if len(inv) != 4 || inv[0].Risk != algo.RiskCritical || inv[0].Location != "/a/a.gpg" || inv[1].Risk != algo.RiskHigh {
		t.Fatalf("inventory: %+v", inv)
	}
	for q, want := range map[string]int{
		"risk=high": 2, "q=B.RWP": 2, "format=RWP": 2, "quantum_vulnerable=true": 2,
		"q=rsa": 2, "q=%25": 0, "q=_": 0, // LIKE wildcards are literal
		"risk=critical&q=/a/": 1,
	} {
		h.json("GET", "/api/v1/inventory?"+q, admin, nil, &inv, 200)
		if len(inv) != want {
			t.Errorf("%s: %d findings, want %d", q, len(inv), want)
		}
	}
	// A newer scan of /a replaces its findings; pruned scans leave none behind.
	h.json("POST", "/api/v1/scans/import", admin, &scan.Result{Tool: "rewrap", Source: "/a", Finished: time.Now().UTC().Add(time.Second)}, nil, 201)
	h.json("GET", "/api/v1/inventory?q=/a/", admin, nil, &inv, 200)
	if len(inv) != 0 {
		t.Fatalf("old scan's findings still listed: %+v", inv)
	}
	// Only the newest scan of each source is indexed.
	var n int
	h.s.DB().QueryRow(`SELECT COUNT(*) FROM findings f JOIN scans s ON s.id = f.scan_id WHERE s.location = '/a'`).Scan(&n)
	if n != 0 {
		t.Fatalf("%d findings of /a's older scan still indexed", n)
	}
	h.s.DB().Exec(`DELETE FROM scans WHERE location = '/b'`)
	h.s.pruneFindings()
	h.s.DB().QueryRow(`SELECT COUNT(*) FROM findings WHERE scan_id NOT IN (SELECT id FROM scans)`).Scan(&n)
	if n != 0 {
		t.Fatalf("%d orphaned findings", n)
	}
}

// Scans stored before the index existed are indexed when the server starts.
func TestFindingsIndexBackfill(t *testing.T) {
	path, key := servertest.DB(t)
	s, err := New(Config{DBPath: path, AuditKeyFile: key, AdminToken: admin})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.storeScan(api.Job{AgentID: "import", Location: "/old"}, sampleScan("/old", algo.RiskCritical)); err != nil {
		t.Fatal(err)
	}
	s.DB().Exec(`DELETE FROM findings`)
	s.DB().Exec(`UPDATE scans SET indexed = 0`)
	s.Close()
	s, err = New(Config{DBPath: path, AuditKeyFile: key, AdminToken: admin})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var n int
	s.DB().QueryRow(`SELECT COUNT(*) FROM findings`).Scan(&n)
	if n != 2 {
		t.Fatalf("backfill indexed %d findings", n)
	}
}

// LatestResults decodes each scan once and reuses it while it stays the
// latest for its source.
// Heavy views are computed once per inventory: a new scan recomputes a
// quick view at once, while a slow one is served from the cache (marked
// stale) and recomputed in the background.
func TestAnalyzeCachesPerInventory(t *testing.T) {
	h := newHarness(t)
	h.json("POST", "/api/v1/scans/import", admin, sampleScan("/a", algo.RiskCritical), nil, 201)
	var calls atomic.Int32
	count := func(l *Latest) (any, error) {
		calls.Add(1)
		n := 0
		for range l.Results() {
			n++ // sources
		}
		return n, nil
	}
	for i := 0; i < 3; i++ {
		v, _, stale, err := h.s.Analyze("count", "k", count)
		if err != nil || v.(int) != 1 || stale {
			t.Fatal(v, stale, err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("computed %d times for one inventory", calls.Load())
	}
	h.json("POST", "/api/v1/scans/import", admin, sampleScan("/b", algo.RiskHigh), nil, 201)
	if v, _, stale, _ := h.s.Analyze("count", "k", count); v.(int) != 2 || stale {
		t.Fatalf("a quick view must be fresh: %v stale=%v", v, stale)
	}
	if v, _, _, _ := h.s.Analyze("count", "other key", count); v.(int) != 2 || calls.Load() != 3 {
		t.Fatalf("a new key recomputes: %v after %d calls", v, calls.Load())
	}

	// A slow view: the cached value is served while a new one is computed.
	release := make(chan struct{})
	slow := func(l *Latest) (any, error) {
		if calls.Add(1) > 4 {
			<-release
		}
		n := 0
		for range l.Results() {
			n++ // sources
		}
		return n, nil
	}
	h.s.Analyze("slow", "", slow)
	h.s.analyses["slow"].took = time.Minute // as if it had taken long
	h.json("POST", "/api/v1/scans/import", admin, sampleScan("/c", algo.RiskHigh), nil, 201)
	v, _, stale, err := h.s.Analyze("slow", "", slow)
	if err != nil || v.(int) != 2 || !stale {
		t.Fatalf("want the cached value, stale: %v %v %v", v, stale, err)
	}
	close(release)
	deadline := time.Now().Add(5 * time.Second)
	for {
		v, _, stale, _ = h.s.Analyze("slow", "", slow)
		if v.(int) == 3 && !stale {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("background recompute never landed: %v stale=%v", v, stale)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Several servers can share one database (PostgreSQL): a job is claimed
// once however many claims race, and audit entries from all servers form
// one valid chain.
func TestSharedDatabase(t *testing.T) {
	path, key := servertest.DB(t)
	var servers []*Server
	for i := 0; i < 2; i++ {
		s, err := New(Config{DBPath: path, AuditKeyFile: key, AdminToken: admin})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		servers = append(servers, s)
	}
	h := &harness{t, servers[0], httptest.NewServer(servers[0].Handler())}
	t.Cleanup(h.srv.Close)
	h2 := httptest.NewServer(servers[1].Handler())
	t.Cleanup(h2.Close)
	agentID, agentTok := h.agent("a1", []string{"/data"}, false)
	h.json("POST", "/api/v1/jobs", admin, api.JobRequest{Kind: api.JobScan, AgentID: agentID, Location: "/data"}, nil, 201)

	var wg sync.WaitGroup
	var mu sync.Mutex
	claimed := 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(base string) {
			defer wg.Done()
			req, _ := http.NewRequest("POST", base+"/api/v1/agent/jobs/claim", nil)
			req.Header.Set("Authorization", "Bearer "+agentTok)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				return
			}
			resp.Body.Close()
			if resp.StatusCode == 200 {
				mu.Lock()
				claimed++
				mu.Unlock()
			}
		}([]string{h.srv.URL, h2.URL}[i%2])
	}
	wg.Wait()
	if claimed != 1 {
		t.Fatalf("job claimed %d times", claimed)
	}

	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			servers[i%2].Audit("test", "concurrent", "", strconv.Itoa(i))
		}(i)
	}
	wg.Wait()
	for _, s := range servers {
		if e := s.auditErr.Load(); e != nil {
			t.Fatalf("audit append failed: %v", e)
		}
	}
	if ok, bad, err := servers[1].VerifyAudit(); !ok || err != nil {
		t.Fatalf("audit chain broken at %d: %v", bad, err)
	}
}

func TestSetup(t *testing.T) {
	h := newHarness(t)
	var st api.Setup
	h.json("GET", "/api/v1/setup", admin, nil, &st, 200)
	if st.Completed || st.OrgName != "" || st.Agents != 0 || st.Scans != 0 {
		t.Fatalf("fresh server: %+v", st)
	}
	if code, _ := h.do("GET", "/api/v1/setup", "", nil); code != 401 {
		t.Fatalf("unauthenticated GET: %d", code)
	}
	for _, bad := range []string{"", "   ", "two\nlines", strings.Repeat("x", 101)} {
		if code, _ := h.do("PUT", "/api/v1/setup", admin, map[string]any{"org_name": bad}); code != 400 {
			t.Errorf("org name %q: status %d, want 400", bad, code)
		}
	}
	h.json("PUT", "/api/v1/setup", admin, map[string]any{"org_name": "  Acme Security "}, &st, 200)
	if st.OrgName != "Acme Security" || st.Completed {
		t.Fatalf("after naming: %+v", st)
	}
	var ag api.AgentCreated
	h.json("POST", "/api/v1/agents", admin, map[string]string{"name": "a1"}, &ag, 201)
	h.json("PUT", "/api/v1/setup", admin, map[string]any{"completed": true}, &st, 200)
	if !st.Completed || st.Agents != 1 || st.OrgName != "Acme Security" {
		t.Fatalf("after completing: %+v", st)
	}
	// An agent token cannot change setup.
	if code, _ := h.do("PUT", "/api/v1/setup", ag.Token, map[string]any{"completed": false}); code != 403 && code != 401 {
		t.Fatalf("agent PUT: %d", code)
	}
	var entries []api.AuditEntry
	h.json("GET", "/api/v1/audit", admin, nil, &entries, 200)
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Action] = true
	}
	if !seen["setup.org_name"] || !seen["setup.completed"] {
		t.Fatalf("setup changes not audited: %v", seen)
	}
}

func TestSealedSecrets(t *testing.T) {
	h := newHarness(t)
	s := h.s
	sealed, err := s.SealSecret("tickets", []byte("tok-123"))
	if err != nil || strings.Contains(sealed, "tok-123") || !strings.HasPrefix(sealed, "v1:") {
		t.Fatalf("seal: %q %v", sealed, err)
	}
	if p, err := s.OpenSecret("tickets", sealed); err != nil || string(p) != "tok-123" {
		t.Fatalf("open: %q %v", p, err)
	}
	// Bound to its purpose, and tamper-evident.
	if _, err := s.OpenSecret("other", sealed); err == nil {
		t.Fatal("opened under another purpose")
	}
	bad := sealed[:len(sealed)-2] + "AA"
	if _, err := s.OpenSecret("tickets", bad); err == nil {
		t.Fatal("opened a tampered value")
	}
	if _, err := s.OpenSecret("tickets", "plain"); err == nil {
		t.Fatal("opened a value that was never sealed")
	}
}

// Uploads are stored a few at a time; one that waits too long is asked to
// retry, and the agent API stays answerable meanwhile.
func TestUploadsWaitTheirTurn(t *testing.T) {
	db, key := servertest.DB(t)
	s, err := New(Config{DBPath: db, AuditKeyFile: key, AdminToken: admin, UploadLimit: 1})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(func() { srv.Close(); s.Close() })
	h := &harness{t, s, srv}
	defer func(d time.Duration) { uploadWait = d }(uploadWait)
	uploadWait = 50 * time.Millisecond

	s.uploads <- struct{}{} // another upload is being stored
	code, _ := h.do("POST", "/api/v1/scans/import", admin, sampleScan("/a", algo.RiskHigh))
	if code != 503 {
		t.Fatalf("got %d while the only slot is taken, want 503", code)
	}
	h.json("GET", "/api/v1/overview", admin, nil, nil, 200)
	<-s.uploads
	h.json("POST", "/api/v1/scans/import", admin, sampleScan("/a", algo.RiskHigh), nil, 201)
}

// Work that must happen once runs on one server at a time, however many
// share the database.
func TestClusterLock(t *testing.T) {
	path, key := servertest.DB(t)
	var ss []*Server
	for i := 0; i < 2; i++ {
		s, err := New(Config{DBPath: path, AuditKeyFile: key, AdminToken: admin})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		ss = append(ss, s)
	}
	unlock, ok := ss[0].TryClusterLock("job")
	if !ok {
		t.Fatal("first lock refused")
	}
	if _, ok := ss[1].TryClusterLock("job"); ok {
		t.Fatal("a second server took a held lock")
	}
	if u, ok := ss[1].TryClusterLock("other job"); !ok {
		t.Fatal("locks of different names collide")
	} else {
		u()
	}
	unlock()
	u, ok := ss[1].ClusterLock("job", time.Second)
	if !ok {
		t.Fatal("lock not free after unlock")
	}
	u()
}

// A server whose audit key is missing does not make a new one over an
// existing log (it could never verify it), and a malformed key says how to
// make a good one.
func TestAuditKeyMustMatchTheLog(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "r.db")
	s, err := New(Config{DBPath: db, AdminToken: admin})
	if err != nil {
		t.Fatal(err)
	}
	s.Audit("test", "x", "", "")
	s.Close()
	os.Rename(db+".audit-key", db+".moved")
	if _, err := New(Config{DBPath: db, AdminToken: admin}); err == nil || !strings.Contains(err.Error(), "sealed with") {
		t.Fatalf("started without its audit key: %v", err)
	}
	os.WriteFile(db+".audit-key", []byte("not hex\n"), 0o600)
	if _, err := New(Config{DBPath: db, AdminToken: admin}); err == nil || !strings.Contains(err.Error(), "openssl rand -hex 32") {
		t.Fatalf("malformed key: %v", err)
	}
}

// Deleting the sealed head, with or without the newest entries, is
// detected; a log from before sealing is adopted once, with an entry.
func TestAuditHeadRequired(t *testing.T) {
	h := newHarness(t)
	if ok, _, err := h.s.VerifyAudit(); !ok || err != nil {
		t.Fatalf("empty sealed log: ok=%v err=%v", ok, err)
	}
	h.s.Audit("alice", "x", "t", "")
	h.s.DB().Exec(`DELETE FROM settings WHERE key = 'audit_head'`)
	if ok, _, _ := h.s.VerifyAudit(); ok {
		t.Fatal("a missing head went undetected")
	}
	h.s.DB().Exec(`DELETE FROM audit`)
	if ok, _, _ := h.s.VerifyAudit(); ok {
		t.Fatal("deleting the whole log and its head went undetected")
	}

	// A log written before sealing existed: unsealed rows, no head.
	db, key := servertest.DB(t)
	old, err := New(Config{DBPath: db, AuditKeyFile: key, AdminToken: admin})
	if err != nil {
		t.Fatal(err)
	}
	old.DB().Exec(`DELETE FROM settings WHERE key = 'audit_head'`)
	ts := time.Now().UTC().Format(time.RFC3339Nano)
	hash := auditHash(zeroHash, 1, ts, "bob", "y", "", "")
	old.DB().Exec(`INSERT INTO audit(seq, ts, actor, action, target, details, prev_hash, hash, hv) VALUES(1,?,?,?,?,?,?,?,1)`, ts, "bob", "y", "", "", zeroHash, hash)
	old.Close()
	re, err := New(Config{DBPath: db, AuditKeyFile: key, AdminToken: admin})
	if err != nil {
		t.Fatal(err)
	}
	defer re.Close()
	if ok, bad, err := re.VerifyAudit(); !ok || err != nil {
		t.Fatalf("adopted log: ok=%v bad=%d err=%v", ok, bad, err)
	}
	var action string
	re.DB().QueryRow(`SELECT action FROM audit ORDER BY seq DESC LIMIT 1`).Scan(&action)
	if action != "audit.sealed" {
		t.Fatalf("adoption not recorded: newest entry %q", action)
	}
}

func TestCleanLocation(t *testing.T) {
	for loc, want := range map[string]bool{
		"/data": true, "/data/": true, "/": true, "s3://bucket": true, "s3://bucket/": true, "s3://bucket/a/b": true,
		"/data/./x": false, "/data//x": false, "/data/x/..": false, "/data/x/.": false, "s3://bucket//a": false,
		"s3://bucket/a/../b": false, "": false, "a\x00b": false,
		// Windows: a backslash separates parts too.
		`C:\data`: true, `C:\ProgramData\Rewrap\demo\`: true, `\\server\share\x`: true,
		`C:\data\..\secret`: false, `C:\data\.\x`: false, `C:\data\\x`: false, `C:\data/..`: false,
	} {
		if got := cleanLocation(loc); got != want {
			t.Errorf("cleanLocation(%q) = %v, want %v", loc, got, want)
		}
	}
}

// QA SRV-2: erasing the whole audit log and its sealed head, then
// restarting, cannot be told from a database that never logged anything,
// but it is not reported as a plain valid chain: the server seals the log
// again with an entry saying so, and the verify endpoint reports when.
func TestErasedAuditLogIsReportedAsResealed(t *testing.T) {
	db, key := servertest.DB(t)
	s, err := New(Config{DBPath: db, AuditKeyFile: key, AdminToken: admin})
	if err != nil {
		t.Fatal(err)
	}
	if ts, _ := s.AuditResealed(); ts != "" {
		t.Fatalf("a new database reported as re-sealed at %s", ts)
	}
	s.Audit("alice", "policies.update", "", "")
	s.DB().Exec(`DELETE FROM audit`)
	s.DB().Exec(`DELETE FROM settings WHERE key = 'audit_head'`)
	s.Close()

	re, err := New(Config{DBPath: db, AuditKeyFile: key, AdminToken: admin})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(re.Handler())
	t.Cleanup(func() { srv.Close(); re.Close() })
	h := &harness{t, re, srv}
	var v struct {
		Valid      bool   `json:"valid"`
		Resealed   bool   `json:"resealed"`
		ResealedAt string `json:"resealed_at"`
		Note       string `json:"note"`
	}
	h.json("GET", "/api/v1/audit/verify", admin, nil, &v, 200)
	if !v.Valid || !v.Resealed || v.ResealedAt == "" || !strings.Contains(v.Note, "erased") {
		t.Fatalf("verify after erasing the log: %+v", v)
	}
	var action string
	re.DB().QueryRow(`SELECT action FROM audit WHERE seq = 1`).Scan(&action)
	if action != ActionAuditResealed {
		t.Fatalf("first entry %q, want %s", action, ActionAuditResealed)
	}
	// Removing the re-seal entry breaks the chain.
	re.DB().Exec(`DELETE FROM audit WHERE seq = 1`)
	if ok, _, _ := re.VerifyAudit(); ok {
		t.Fatal("removing the re-seal entry went undetected")
	}
}

// A fresh database is sealed silently, and its verify result says it was
// never re-sealed.
func TestNewAuditLogIsNotResealed(t *testing.T) {
	h := newHarness(t)
	var v map[string]any
	h.json("GET", "/api/v1/audit/verify", admin, nil, &v, 200)
	if v["valid"] != true || v["resealed"] != false || v["resealed_at"] != nil {
		t.Fatalf("verify on a new database: %v", v)
	}
}

// Inventory search matches the whole term wherever it looks the index up
// (PostgreSQL uses the term's most selective word), and limit caps the
// rows, highest risk first (C2 follow-up: faster inventory search).
func TestInventorySearchAndLimit(t *testing.T) {
	h := newHarness(t)
	var fs []scan.Finding
	for i := range 60 {
		r := []algo.Risk{algo.RiskLow, algo.RiskHigh, algo.RiskCritical}[i%3]
		fs = append(fs, scan.Finding{Location: fmt.Sprintf("/srv/host-%04d/dept-%02d/file-%03d.pem", i%7, i%5, i), Format: "Private key", Risk: r, QuantumVulnerable: true})
	}
	fs = append(fs, scan.Finding{Location: "/srv/other/0003-host.pem", Format: "Private key", Risk: algo.RiskCritical, QuantumVulnerable: true})
	res := scan.Result{Tool: "rewrap", Source: "/srv", Finished: time.Now().UTC(), Findings: fs, Summary: scan.Summary{Findings: len(fs)}}
	h.json("POST", "/api/v1/scans/import", admin, res, nil, 201)
	count := func(term string) int {
		n := 0
		for _, f := range fs {
			if strings.Contains(strings.ToLower(f.Location), term) {
				n++
			}
		}
		return n
	}
	for _, term := range []string{"host-0003", "dept-02/file-0", "0003", "file-01", "pem"} {
		var inv []scan.Finding
		h.json("GET", "/api/v1/inventory?q="+url.QueryEscape(term), admin, nil, &inv, 200)
		if len(inv) != count(term) {
			t.Errorf("%q: %d findings, want %d", term, len(inv), count(term))
		}
		for _, f := range inv {
			if !strings.Contains(f.Location, term) {
				t.Errorf("%q matched %s", term, f.Location)
			}
		}
	}
	var inv []scan.Finding
	h.json("GET", "/api/v1/inventory?limit=5", admin, nil, &inv, 200)
	if len(inv) != 5 || inv[0].Risk != algo.RiskCritical || inv[4].Risk != algo.RiskCritical {
		t.Fatalf("limit 5: %d findings, first %v", len(inv), inv)
	}
	if code, _ := h.do("GET", "/api/v1/inventory?limit=0", admin, nil); code != 400 {
		t.Fatalf("limit=0: %d", code)
	}
}

func TestSearchToken(t *testing.T) {
	for term, want := range map[string]string{
		"host-0042": "0042", "rsa-2048": "2048", "payroll": "payroll", "dept-03/project-1": "project",
		"ab": "ab", "file-000123.pem": "000123", "a-b": "a-b",
	} {
		if got := searchToken(term); got != want {
			t.Errorf("searchToken(%q) = %q, want %q", term, got, want)
		}
	}
}

// Review UI-3: the audit log pages newest first, so the web UI never loads
// a long chain whole.
func TestAuditPaging(t *testing.T) {
	h := newHarness(t)
	for i := 0; i < 30; i++ {
		h.s.Audit("tester", "test.entry", fmt.Sprintf("t%d", i), "")
	}
	var all, page1, page2 []api.AuditEntry
	h.json("GET", "/api/v1/audit", admin, nil, &all, 200)
	if len(all) < 30 {
		t.Fatalf("listed %d entries", len(all))
	}
	h.json("GET", "/api/v1/audit?limit=10", admin, nil, &page1, 200)
	if len(page1) != 10 || page1[0].Seq != all[0].Seq {
		t.Fatalf("first page: %d entries from #%d, want 10 from #%d", len(page1), page1[0].Seq, all[0].Seq)
	}
	h.json("GET", fmt.Sprintf("/api/v1/audit?limit=10&before=%d", page1[9].Seq), admin, nil, &page2, 200)
	if len(page2) != 10 || page2[0].Seq != page1[9].Seq-1 {
		t.Fatalf("second page starts at #%d, want #%d", page2[0].Seq, page1[9].Seq-1)
	}
	for i := 1; i < len(page2); i++ {
		if page2[i].Seq >= page2[i-1].Seq {
			t.Fatalf("not newest first: %d after %d", page2[i].Seq, page2[i-1].Seq)
		}
	}
	var last []api.AuditEntry
	h.json("GET", "/api/v1/audit?before=1", admin, nil, &last, 200)
	if len(last) != 0 {
		t.Fatalf("entries before #1: %d", len(last))
	}
	for _, bad := range []string{"limit=0", "limit=x", "before=0", "before=-3"} {
		h.json("GET", "/api/v1/audit?"+bad, admin, nil, nil, 400)
	}
}

// Phase H6: GET /api/v1/traffic merges the coverage of the newest scan of
// each log source; a coverage that does not add up is not stored.
func TestTrafficCoverageAPI(t *testing.T) {
	h := newHarness(t)
	cov := func(svc string, pq, classical, failed int, day string) *scan.TrafficCoverage {
		c := scan.CoverageCounts{Connections: pq + classical, PQ: pq, Classical: classical, Failed: failed}
		return &scan.TrafficCoverage{Total: c,
			Services: []scan.ServiceCoverage{{Location: svc, CoverageCounts: c}},
			Clients:  []scan.ClientCoverage{{Group: "10.0.0.0/24", CoverageCounts: c, NeverPQ: pq == 0 && classical > 0}},
			Days:     []scan.DayCoverage{{Date: day, CoverageCounts: c}}}
	}
	imp := func(src string, c *scan.TrafficCoverage) {
		res := &scan.Result{Source: src, TrafficCoverage: c}
		if _, err := h.s.ImportScan("test", res); err != nil {
			t.Fatal(err)
		}
	}
	imp("/logs/zeek", cov("tls://a.example.com:443", 3, 1, 0, "2026-12-01"))
	imp("/logs/nginx", cov("tls://b.example.com:443", 0, 4, 2, "2026-12-02"))
	imp("/logs/old", cov("tls://c.example.com:443", 9, 0, 0, "2026-11-01"))
	imp("/logs/old", cov("tls://c.example.com:443", 1, 1, 0, "2026-12-03")) // newer scan replaces the older
	// Forged: a total its services do not add up to.
	bad := cov("tls://d.example.com:443", 0, 5, 0, "2026-12-04")
	bad.Total.PQ, bad.Total.Classical = 5, 0
	imp("/logs/forged", bad)

	var tr api.Traffic
	h.json("GET", "/api/v1/traffic", admin, nil, &tr, 200)
	if tr.Sources != 3 || tr.Coverage.Total != (scan.CoverageCounts{Connections: 10, PQ: 4, Classical: 6, Failed: 2}) {
		t.Fatalf("merged: %d sources, %+v", tr.Sources, tr.Coverage.Total)
	}
	if tr.Share == nil || int(*tr.Share) != 40 {
		t.Fatalf("share %v", tr.Share)
	}
	if tr.Coverage.Services[0].Location != "tls://b.example.com:443" || len(tr.Coverage.Services) != 3 {
		t.Errorf("services: %+v", tr.Coverage.Services)
	}
	if len(tr.Coverage.Days) != 3 || tr.Coverage.Days[0].Date != "2026-12-01" {
		t.Errorf("days: %+v", tr.Coverage.Days)
	}
	if g := tr.Coverage.Clients; len(g) != 1 || g[0].PQ != 4 || g[0].NeverPQ {
		t.Errorf("clients: %+v", g)
	}
}

// Phase H6c: a newer scan of a log source that shows a lower post-quantum
// share, more failed handshakes or a new suspect path writes audit
// entries (the SIEM's events); the same again writes none.
func TestTrafficEvents(t *testing.T) {
	h := newHarness(t)
	mk := func(pq, classical, failed int, suspect bool) *scan.Result {
		c := scan.CoverageCounts{Connections: pq + classical, PQ: pq, Classical: classical, Failed: failed}
		cov := &scan.TrafficCoverage{Total: c, Services: []scan.ServiceCoverage{{Location: "tls://app.example.com:443", CoverageCounts: c}},
			Clients: []scan.ClientCoverage{{Group: "10.20.4.0/24", CoverageCounts: c}}}
		if suspect {
			cov.SuspectPaths = []scan.SuspectPath{{Client: "10.20.4.0/24", Service: "tls://app.example.com:443", Confidence: "high", CoverageCounts: scan.CoverageCounts{Failed: failed}, Check: "rewrap pqcheck tls://app.example.com:443"}}
		}
		return &scan.Result{Source: "/var/log/zeek", TrafficCoverage: cov}
	}
	count := func(action string) int {
		var entries []api.AuditEntry
		h.json("GET", "/api/v1/audit", admin, nil, &entries, 200)
		n := 0
		for _, e := range entries {
			if e.Action == action {
				n++
			}
		}
		return n
	}
	for _, r := range []*scan.Result{mk(80, 20, 0, false), mk(60, 40, 12, true), mk(60, 40, 12, true), mk(62, 38, 12, true)} {
		if _, err := h.s.ImportScan("test", r); err != nil {
			t.Fatal(err)
		}
	}
	if count(ActionTrafficShareDropped) != 1 || count(ActionTrafficFailuresRose) != 1 || count(ActionTrafficSuspectPath) != 1 {
		t.Fatalf("events: dropped %d, failures %d, suspect %d; want 1 each", count(ActionTrafficShareDropped), count(ActionTrafficFailuresRose), count(ActionTrafficSuspectPath))
	}
	var entries []api.AuditEntry
	h.json("GET", "/api/v1/audit?limit=20", admin, nil, &entries, 200)
	for _, e := range entries {
		if e.Action == ActionTrafficShareDropped && !strings.Contains(e.Details, "from 80.0% to 60.0%") {
			t.Errorf("details: %s", e.Details)
		}
	}
}

// Review HR-1: one report cannot raise another's figures for a service;
// reports that do not add up, overflow, or carry invalid rows or paths
// lose their coverage, and the scan says why.
func TestTrafficCoverageCannotBeForged(t *testing.T) {
	h := newHarness(t)
	one := func(svc string, pq, classical int) *scan.TrafficCoverage {
		c := scan.CoverageCounts{Connections: pq + classical, PQ: pq, Classical: classical}
		return &scan.TrafficCoverage{Total: c, Services: []scan.ServiceCoverage{{Location: svc, CoverageCounts: c}},
			Clients: []scan.ClientCoverage{{Group: "10.0.0.0/24", CoverageCounts: c}}}
	}
	imp := func(src string, c *scan.TrafficCoverage) *scan.Result {
		r := &scan.Result{Source: src, TrafficCoverage: c}
		if _, err := h.s.ImportScan("test", r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	imp("/logs/real", one("tls://pay.example.com:443", 0, 1000))
	imp("/logs/fake", one("tls://pay.example.com:443", 1_000_000, 0))
	var tr api.Traffic
	h.json("GET", "/api/v1/traffic", admin, nil, &tr, 200)
	if len(tr.Coverage.Services) != 1 || tr.Coverage.Services[0].PQ != 0 || tr.Coverage.Total.Connections != 1000 || *tr.Share != 0 {
		t.Fatalf("a second report raised the service: %+v share %v", tr.Coverage.Services, *tr.Share)
	}
	if len(tr.Reports) != 2 {
		t.Fatalf("reports: %+v", tr.Reports)
	}

	bad := map[string]func(c *scan.TrafficCoverage){
		"overflow": func(c *scan.TrafficCoverage) {
			x := scan.CoverageCounts{Connections: 0, PQ: math.MaxInt, Unknown: math.MaxInt, Resumed: 2}
			c.Total, c.Services[0].CoverageCounts, c.Clients[0].CoverageCounts = x, x, x
		},
		"negative path": func(c *scan.TrafficCoverage) {
			c.SuspectPaths = []scan.SuspectPath{{Client: "10.0.0.0/24", Service: "tls://pay.example.com:443", Confidence: "high", CoverageCounts: scan.CoverageCounts{Failed: -5}}}
		},
		"path to a service not reported": func(c *scan.TrafficCoverage) {
			c.SuspectPaths = []scan.SuspectPath{{Client: "10.0.0.0/24", Service: "tls://bank.example.com:443", Confidence: "high", CoverageCounts: scan.CoverageCounts{Failed: 1}}}
		},
		"newline in a network":  func(c *scan.TrafficCoverage) { c.Clients[0].Group = "10.0.0.0/24\nFAKE" },
		"clients do not add up": func(c *scan.TrafficCoverage) { c.Clients[0].PQ++; c.Clients[0].Connections++ },
		"not an endpoint":       func(c *scan.TrafficCoverage) { c.Services[0].Location = "/etc/passwd" },
		"ends before it starts": func(c *scan.TrafficCoverage) { c.From = time.Now(); c.To = c.From.Add(-time.Hour) },
	}
	for name, spoil := range bad {
		c := one("tls://pay.example.com:443", 1, 1)
		spoil(c)
		r := imp("/logs/"+strings.ReplaceAll(name, " ", "-"), c)
		if r.TrafficCoverage != nil || len(r.Skipped) == 0 || !strings.Contains(r.Skipped[len(r.Skipped)-1], "traffic coverage left out") {
			t.Errorf("%s: kept (%v)", name, r.Skipped)
		}
	}
	h.json("GET", "/api/v1/traffic", admin, nil, &tr, 200)
	if tr.Sources != 2 {
		t.Errorf("rejected reports counted: %d sources", tr.Sources)
	}
}

// Review HR-2: path check labels in an imported scan are not trusted: no
// audit entry, however many findings carry them.
func TestImportedPathCheckIsIgnored(t *testing.T) {
	h := newHarness(t)
	var fs []scan.Finding
	for i := 0; i < 3; i++ {
		fs = append(fs, scan.Finding{Location: "tls://bank.example.com:443", Format: "TLS endpoint", Labels: map[string]string{"path_check": "broken", "path_check_from": "ops\nFAKE: AAAAA"}})
	}
	if _, err := h.s.ImportScan("test", &scan.Result{Source: "tls://bank.example.com:443", Findings: fs}); err != nil {
		t.Fatal(err)
	}
	var entries []api.AuditEntry
	h.json("GET", "/api/v1/audit", admin, nil, &entries, 200)
	for _, e := range entries {
		if e.Action == ActionTrafficPathBroken {
			t.Fatalf("imported label wrote %s: %s", e.Action, e.Details)
		}
	}
}

// Review HR-8: stored coverage is read once per change to the inventory,
// and a new upload is still seen at once.
func TestTrafficSourcesCached(t *testing.T) {
	h := newHarness(t)
	c := scan.CoverageCounts{Connections: 2, PQ: 1, Classical: 1}
	cov := func(svc string) *scan.TrafficCoverage {
		return &scan.TrafficCoverage{Total: c, Services: []scan.ServiceCoverage{{Location: svc, CoverageCounts: c}}}
	}
	h.s.ImportScan("test", &scan.Result{Source: "/logs/a", TrafficCoverage: cov("tls://a.example.com:443")})
	a, _ := h.s.trafficSources()
	b, _ := h.s.trafficSources()
	if len(a) != 1 || &a[0] != &b[0] {
		t.Fatal("not served from the cache")
	}
	h.s.ImportScan("test", &scan.Result{Source: "/logs/b", TrafficCoverage: cov("tls://b.example.com:443")})
	if tr, _ := h.s.Traffic(nil); tr.Sources != 2 {
		t.Fatalf("new upload not seen: %d sources", tr.Sources)
	}
}

// Review HR-9: the same logs read twice (an agent and an import) count
// once, clients included, and a source that stopped reporting is left out.
func TestTrafficDuplicateAndStaleSources(t *testing.T) {
	h := newHarness(t)
	now := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	cov := func(svc string, to time.Time) *scan.TrafficCoverage {
		c := scan.CoverageCounts{Connections: 10, PQ: 5, Classical: 5}
		return &scan.TrafficCoverage{From: to.Add(-time.Hour), To: to, Total: c,
			Services: []scan.ServiceCoverage{{Location: svc, CoverageCounts: c}},
			Clients:  []scan.ClientCoverage{{Group: "10.0.0.0/24", CoverageCounts: c}}}
	}
	h.s.ImportScan("test", &scan.Result{Source: "/logs/a", TrafficCoverage: cov("tls://a.example.com:443", now)})
	h.s.ImportScan("test", &scan.Result{Source: "/copy/of/a", TrafficCoverage: cov("tls://a.example.com:443", now)})
	h.s.ImportScan("test", &scan.Result{Source: "/logs/old", TrafficCoverage: cov("tls://old.example.com:443", now.AddDate(0, 0, -60))})
	tr, err := h.s.Traffic(nil)
	if err != nil {
		t.Fatal(err)
	}
	if tr.Sources != 1 || tr.Coverage.Total.Connections != 10 || len(tr.Coverage.Clients) != 1 || tr.Coverage.Clients[0].Connections != 10 || len(tr.Coverage.Services) != 1 {
		t.Fatalf("sources %d total %+v clients %+v services %+v", tr.Sources, tr.Coverage.Total, tr.Coverage.Clients, tr.Coverage.Services)
	}
	var dup, stale int
	for _, r := range tr.Reports {
		if r.Duplicate {
			dup++
		}
		if r.Stale {
			stale++
		}
	}
	if dup != 1 || stale != 1 || len(tr.Reports) != 3 {
		t.Fatalf("reports: %+v", tr.Reports)
	}
	if !tr.Coverage.From.Equal(now.Add(-time.Hour)) {
		t.Errorf("a stale source widened the dates: %v", tr.Coverage.From)
	}
}

// Review HR-14: a report past 5,000 services (the reader's limit, the rest
// counted as "other") is stored whole, and the report says so.
func TestTrafficCoverageOverflowRow(t *testing.T) {
	h := newHarness(t)
	o := netscan.NewObserver()
	var b strings.Builder
	b.WriteString("#separator \\x09\n#path\tssl\n#fields\tts\tid.orig_h\tid.resp_h\tid.resp_p\tversion\tcurve\tserver_name\testablished\n")
	for i := 0; i < 5003; i++ {
		fmt.Fprintf(&b, "1798725600\t10.0.0.1\t192.0.2.1\t443\tTLSv13\tx25519\th%d.example.com\tT\n", i)
	}
	p := filepath.Join(t.TempDir(), "ssl.log")
	os.WriteFile(p, []byte(b.String()), 0o644)
	if err := o.ReadPath(p); err != nil {
		t.Fatal(err)
	}
	res := o.Result("traffic", scan.Options{})
	if n := len(res.TrafficCoverage.Services); n != 5001 {
		t.Fatalf("%d services", n)
	}
	if _, err := h.s.ImportScan("test", res); err != nil {
		t.Fatal(err)
	}
	if res.TrafficCoverage == nil {
		t.Fatalf("overflow row rejected: %v", res.Skipped)
	}
	var out strings.Builder
	netscan.WriteCoverage(&out, netscan.NewCoverageReport(res.TrafficCoverage, nil), "text", 0)
	if !strings.Contains(out.String(), `More than 5,000 services: the rest are counted together as "other"`) {
		t.Errorf("report:\n%.400s", out.String())
	}
}

// Review HR-15: an imported algorithm name the classifier does not know
// keeps the importer's own fields instead of becoming "unknown" at medium
// risk; a known name is still classified.
func TestImportUnknownAlgorithmNames(t *testing.T) {
	h := newHarness(t)
	res := &scan.Result{Source: "/cbom", Findings: []scan.Finding{{Location: "/cbom/app", Format: "CBOM",
		Algorithms: []algo.Info{{Name: "ACME-Internal-Cipher-9"}, {Name: "RSA-2048"}}}}}
	if _, err := h.s.ImportScan("test", res); err != nil {
		t.Fatal(err)
	}
	f := res.Findings[0]
	if a := f.Algorithms[0]; a.Kind != "" || a.Risk != algo.RiskNone {
		t.Errorf("unknown name changed: %+v", a)
	}
	if a := f.Algorithms[1]; a.Kind == "" || !a.QuantumVulnerable {
		t.Errorf("RSA not classified: %+v", a)
	}
}

// Review HR-18: a report dated in the future (or before 1990) is refused,
// so it cannot make every real source look stale.
func TestTrafficFutureReportRefused(t *testing.T) {
	h := newHarness(t)
	now := time.Now().UTC().Truncate(time.Hour)
	mk := func(svc string, pq, classical int, from, to time.Time) *scan.TrafficCoverage {
		c := scan.CoverageCounts{Connections: pq + classical, PQ: pq, Classical: classical}
		return &scan.TrafficCoverage{From: from, To: to, Total: c, Services: []scan.ServiceCoverage{{Location: svc, CoverageCounts: c}}}
	}
	h.s.ImportScan("test", &scan.Result{Source: "/logs/real", TrafficCoverage: mk("tls://pay.example.com:443", 0, 1000, now.Add(-2*time.Hour), now.Add(-time.Hour))})
	for name, c := range map[string]*scan.TrafficCoverage{
		"future":    mk("tls://pay.example.com:443", 1_000_000, 0, now, time.Date(2199, 1, 1, 0, 0, 0, 0, time.UTC)),
		"ancient":   mk("tls://pay.example.com:443", 1_000_000, 0, time.Date(1, 1, 2, 0, 0, 0, 0, time.UTC), now),
		"next week": mk("tls://pay.example.com:443", 1_000_000, 0, now, now.AddDate(0, 0, 7)),
	} {
		r := &scan.Result{Source: "/logs/" + strings.ReplaceAll(name, " ", "-"), TrafficCoverage: c}
		h.s.ImportScan("test", r)
		if r.TrafficCoverage != nil {
			t.Errorf("%s: report kept", name)
		}
	}
	tr, _ := h.s.Traffic(nil)
	if tr.Sources != 1 || *tr.Share != 0 || tr.Reports[0].Stale {
		t.Fatalf("sources %d share %v reports %+v", tr.Sources, *tr.Share, tr.Reports)
	}
}

// Review HR-19: a second upload cannot add to a host another source
// reports (another spelling, another port), and adds no client networks or
// days unless its own figures are used.
func TestTrafficPerHostFromOneSource(t *testing.T) {
	h := newHarness(t)
	mk := func(group string, svcs map[string][2]int) *scan.TrafficCoverage {
		cov := &scan.TrafficCoverage{}
		for loc, n := range svcs {
			c := scan.CoverageCounts{Connections: n[0] + n[1], PQ: n[0], Classical: n[1]}
			cov.Services = append(cov.Services, scan.ServiceCoverage{Location: loc, CoverageCounts: c})
			addCounts(&cov.Total, c)
		}
		cov.Clients = []scan.ClientCoverage{{Group: group, CoverageCounts: cov.Total}}
		return cov
	}
	h.s.ImportScan("test", &scan.Result{Source: "/logs/real", TrafficCoverage: mk("10.0.0.0/24", map[string][2]int{"tls://pay.example.com:443": {0, 1000}})})
	spelled := &scan.Result{Source: "/logs/spelled", TrafficCoverage: mk("10.0.0.0/24", map[string][2]int{"tls://PAY.example.com:443": {1_000_000, 0}})}
	h.s.ImportScan("test", spelled)
	if spelled.TrafficCoverage != nil {
		t.Error("an upper-case address was stored")
	}
	for _, bad := range []string{"tls://pay.example.com:443 x", "tls://pay.example.com:0443", "tls://pay.example.com", "https://pay.example.com:443"} {
		if coverageService(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	h.s.ImportScan("test", &scan.Result{Source: "/logs/port", TrafficCoverage: mk("10.0.0.0/24", map[string][2]int{"tls://pay.example.com:8443": {1_000_000, 0}})})
	tr, _ := h.s.Traffic(nil)
	if tr.Coverage.Total.PQ != 0 || len(tr.Coverage.Services) != 1 || tr.Coverage.Services[0].Location != "tls://pay.example.com:443" {
		t.Fatalf("another port added to the host: %+v", tr.Coverage.Services)
	}
	if g := tr.Coverage.Clients; len(g) != 1 || !g[0].NeverPQ || g[0].PQ != 0 {
		t.Fatalf("a report whose figures are not used changed client networks: %+v", g)
	}
}

// Review HR-21: an agent's path check counts whatever way its job names the
// endpoint (tls://host, https://host, host:port), as its findings write it.
func TestPathCheckJobLocationForms(t *testing.T) {
	for _, loc := range []string{"tls://pay.example.com", "https://pay.example.com", "pay.example.com:443", "tls://pay.example.com:443"} {
		h := newHarness(t)
		res := &scan.Result{Findings: []scan.Finding{{Location: "tls://pay.example.com:443", Labels: map[string]string{"path_check": "broken"}}}}
		h.s.pathCheckEvents(api.Job{AgentID: "agent-1", Location: loc}, res, false)
		var entries []api.AuditEntry
		h.json("GET", "/api/v1/audit", admin, nil, &entries, 200)
		n := 0
		for _, e := range entries {
			if e.Action == ActionTrafficPathBroken && e.Target == "tls://pay.example.com:443" {
				n++
			}
		}
		if n != 1 {
			t.Errorf("job %q: %d entries", loc, n)
		}
	}
}

// Review HR-22: a report whose key exchange is not known hides a host's
// measured share. This is kept on purpose: preferring a known share would
// let a forged report raise a host whose real logs do not record the key
// exchange. It fails safe (a share not known is below any target), and the
// per-source list shows both reports. Pinned here; stated in docs/traffic.md.
func TestTrafficUnknownReportFailsSafe(t *testing.T) {
	h := newHarness(t)
	mk := func(pq, classical, unknown int) *scan.TrafficCoverage {
		c := scan.CoverageCounts{Connections: pq + classical + unknown, PQ: pq, Classical: classical, Unknown: unknown}
		return &scan.TrafficCoverage{Total: c, Services: []scan.ServiceCoverage{{Location: "tls://pay.example.com:443", CoverageCounts: c}}}
	}
	h.s.ImportScan("test", &scan.Result{Source: "/logs/real", TrafficCoverage: mk(900, 100, 0)})
	h.s.ImportScan("test", &scan.Result{Source: "/logs/blank", TrafficCoverage: mk(0, 0, 1)})
	tr, _ := h.s.Traffic(nil)
	if tr.Share != nil || len(tr.Reports) != 2 {
		t.Fatalf("share %v reports %d", tr.Share, len(tr.Reports))
	}
	// And the other way round: a forged known share does not replace a
	// real report whose key exchange is not known.
	h = newHarness(t)
	h.s.ImportScan("test", &scan.Result{Source: "/logs/real", TrafficCoverage: mk(0, 0, 50)})
	h.s.ImportScan("test", &scan.Result{Source: "/logs/forged", TrafficCoverage: mk(1000, 0, 0)})
	if tr, _ = h.s.Traffic(nil); tr.Share != nil {
		t.Fatalf("a forged known share replaced an unknown one: %v", *tr.Share)
	}
}

// Review HR-25: the per-request count comes only from sources whose figures
// are used, and never exceeds the merged connections.
func TestTrafficPerRequestBounded(t *testing.T) {
	h := newHarness(t)
	mk := func(svc string, pq, classical, perReq int) *scan.TrafficCoverage {
		c := scan.CoverageCounts{Connections: pq + classical, PQ: pq, Classical: classical}
		return &scan.TrafficCoverage{Total: c, PerRequest: perReq, Services: []scan.ServiceCoverage{{Location: svc, CoverageCounts: c}}}
	}
	h.s.ImportScan("test", &scan.Result{Source: "/logs/a", TrafficCoverage: mk("tls://a.example.com:443", 0, 10, 0)})
	h.s.ImportScan("test", &scan.Result{Source: "/logs/b", TrafficCoverage: mk("tls://a.example.com:443", 900, 100, 1000)}) // not used: a is more cautious
	tr, _ := h.s.Traffic(nil)
	if tr.Coverage.PerRequest != 0 || tr.Coverage.Total.Connections != 10 {
		t.Fatalf("per request %d of %d", tr.Coverage.PerRequest, tr.Coverage.Total.Connections)
	}
}

// Review HR-27: the per-source list shows an agent's current name, not the
// one cached with its traffic coverage.
func TestTrafficAgentRenamed(t *testing.T) {
	h := newHarness(t)
	id, _ := h.agent("edge-old", []string{"/logs/a"}, false)
	c := scan.CoverageCounts{Connections: 2, PQ: 1, Classical: 1}
	res := &scan.Result{Source: "/logs/a", TrafficCoverage: &scan.TrafficCoverage{Total: c, Services: []scan.ServiceCoverage{{Location: "tls://a.example.com:443", CoverageCounts: c}}}}
	if _, err := h.s.storeScan(api.Job{AgentID: id, Location: "/logs/a"}, res); err != nil {
		t.Fatal(err)
	}
	if tr, _ := h.s.Traffic(nil); len(tr.Reports) != 1 || tr.Reports[0].Agent != "edge-old" {
		t.Fatalf("reports %+v", tr.Reports)
	}
	h.s.db.Exec(`UPDATE agents SET name = 'edge-new' WHERE id = ?`, id)
	if tr, _ := h.s.Traffic(nil); tr.Reports[0].Agent != "edge-new" {
		t.Fatalf("old name after rename: %+v", tr.Reports)
	}
}

// Review FND-7: an operator's import cannot make an agent's finding look
// fixed: an imported finding rating a file as less at risk than the agent's
// newest scan of it is left out (and said so); one rating it as more at
// risk, or a file the agent does not report, is kept.
func TestImportCannotMarkAgentFindingFixed(t *testing.T) {
	h := newHarness(t)
	id, _ := h.agent("edge", []string{"/srv/a"}, false)
	rsa := []algo.Info{{Name: "RSA", Kind: "asymmetric", QuantumVulnerable: true, Risk: algo.RiskHigh}}
	mlkem := []algo.Info{{Name: "ML-KEM-768", Kind: "kem", Risk: algo.RiskNone}}
	h.s.storeScan(api.Job{AgentID: id, Location: "/srv/a"}, &scan.Result{Source: "/srv/a", Summary: scan.Summary{Objects: 2}, Findings: []scan.Finding{
		{Location: "/srv/a/x.gpg", Format: "OpenPGP message", Risk: algo.RiskHigh, QuantumVulnerable: true, Algorithms: rsa},
		{Location: "/srv/a/y.gpg", Format: "OpenPGP message", Risk: algo.RiskMedium, QuantumVulnerable: true, Algorithms: rsa},
	}})
	var before api.Overview
	h.json("GET", "/api/v1/overview", admin, nil, &before, 200)
	res := &scan.Result{Source: "/srv/a", Summary: scan.Summary{Objects: 3}, Findings: []scan.Finding{
		{Location: "/srv/a/x.gpg", Format: "OpenPGP message", Risk: algo.RiskNone, Algorithms: mlkem},                            // "fixed": left out
		{Location: "/srv/a/y.gpg", Format: "OpenPGP message", Risk: algo.RiskCritical, QuantumVulnerable: true, Algorithms: rsa}, // worse: kept
		{Location: "/srv/a/new.gpg", Format: "OpenPGP message", Risk: algo.RiskNone, Algorithms: mlkem},                          // not the agent's: kept
	}}
	if _, err := h.s.ImportScan("op", res); err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 2 || len(res.Skipped) == 0 || !strings.Contains(res.Skipped[len(res.Skipped)-1], "1 imported finding(s) left out") {
		t.Fatalf("findings %+v skipped %v", res.Findings, res.Skipped)
	}
	var inv []map[string]any
	h.json("GET", "/api/v1/inventory", admin, nil, &inv, 200)
	for _, x := range inv {
		if x["location"] == "/srv/a/x.gpg" && x["risk"] == "none" {
			t.Fatalf("the import's safe copy of an agent's finding is in the inventory: %v", inv)
		}
	}
}

// Review SCF-16: findings in test code are not scored, but a label alone
// cannot exempt a finding: one outside a test path still counts.
func TestImportedTestCodeLabel(t *testing.T) {
	h := newHarness(t)
	label := map[string]string{"test_code": "yes"}
	res := &scan.Result{Source: "/repo", Summary: scan.Summary{Objects: 2}, Findings: []scan.Finding{
		{Location: "/repo/src/test/java/KeyTest.java", Format: "Source code", Risk: algo.RiskCritical, QuantumVulnerable: true, Labels: label},
	}}
	h.s.ImportScan("ci", res)
	var ov api.Overview
	h.json("GET", "/api/v1/overview", admin, nil, &ov, 200)
	if ov.Score != 100 || ov.Findings != 1 {
		t.Fatalf("test code only: score %d findings %d", ov.Score, ov.Findings)
	}
	h.s.ImportScan("ci", &scan.Result{Source: "/repo2", Summary: scan.Summary{Objects: 1}, Findings: []scan.Finding{
		{Location: "/repo2/src/main/Crypto.java", Format: "Source code", Risk: algo.RiskCritical, QuantumVulnerable: true, Labels: map[string]string{"test_code": "yes"}},
	}})
	h.json("GET", "/api/v1/overview", admin, nil, &ov, 200)
	if ov.Score >= 40 {
		t.Fatalf("a forged test_code label lifted the score: %d", ov.Score)
	}
}

// Review PF-1: a dropped finding cannot come back through the import's own
// claimed summary.
func TestImportClaimedSummaryCannotMarkFixed(t *testing.T) {
	h := newHarness(t)
	id, _ := h.agent("edge", []string{"/srv/a"}, false)
	rsa := []algo.Info{{Name: "RSA", Kind: "asymmetric", QuantumVulnerable: true, Risk: algo.RiskHigh}}
	h.s.storeScan(api.Job{AgentID: id, Location: "/srv/a"}, &scan.Result{Source: "/srv/a", Summary: scan.Summary{Objects: 1}, Findings: []scan.Finding{
		{Location: "/srv/a/x.gpg", Format: "OpenPGP message", Risk: algo.RiskHigh, QuantumVulnerable: true, Algorithms: rsa}}})
	res := &scan.Result{Source: "/srv/a", Summary: scan.Summary{Objects: 1, Findings: 1, ByRisk: map[string]int{"none": 1}}, Findings: []scan.Finding{
		{Location: "/srv/a/x.gpg", Format: "OpenPGP message", Risk: algo.RiskNone}}}
	if _, err := h.s.ImportScan("op", res); err != nil {
		t.Fatal(err)
	}
	var ov api.Overview
	h.json("GET", "/api/v1/overview", admin, nil, &ov, 200)
	if ov.Progress != 0 || ov.Findings != 1 {
		t.Fatalf("claimed summary counted the dropped finding: progress %d findings %d", ov.Progress, ov.Findings)
	}
	for _, s := range ov.Latest {
		if s.AgentID == ImportAgent && s.Findings != 0 {
			t.Fatalf("import still lists %d findings", s.Findings)
		}
	}
}

// Review PF-2: another spelling of the same file is the same file.
func TestImportPathSpellingsCannotMarkFixed(t *testing.T) {
	h := newHarness(t)
	id, _ := h.agent("edge", []string{"/srv/a"}, false)
	rsa := []algo.Info{{Name: "RSA", Kind: "asymmetric", QuantumVulnerable: true, Risk: algo.RiskHigh}}
	h.s.storeScan(api.Job{AgentID: id, Location: "/srv/a"}, &scan.Result{Source: "/srv/a", Summary: scan.Summary{Objects: 1}, Findings: []scan.Finding{
		{Location: "/srv/a/x.gpg", Format: "OpenPGP message", Risk: algo.RiskHigh, QuantumVulnerable: true, Algorithms: rsa}}})
	for _, loc := range []string{"/srv/a//x.gpg", "/srv/a/./x.gpg", "/srv/a/b/../x.gpg", "/SRV/A/X.GPG"} {
		res := &scan.Result{Source: "/srv/a", Summary: scan.Summary{Objects: 1}, Findings: []scan.Finding{{Location: loc, Format: "OpenPGP message", Risk: algo.RiskNone}}}
		h.s.ImportScan("op", res)
		if len(res.Findings) != 0 {
			t.Errorf("%s kept: %+v", loc, res.Findings)
		}
	}
	var ov api.Overview
	h.json("GET", "/api/v1/overview", admin, nil, &ov, 200)
	if ov.Progress != 0 {
		t.Fatalf("progress %d", ov.Progress)
	}
}

// Review PF-3: pinned limits of the FND-7 rule (docs/control-plane.md):
// an older agent scan of a wider source that still lists a file keeps it at
// risk, and a lower-risk extra finding for a file an agent reports is not
// accepted from an import.
func TestImportAgentEvidenceLimits(t *testing.T) {
	h := newHarness(t)
	id, _ := h.agent("edge", []string{"/srv", "/srv/a"}, false)
	rsa := []algo.Info{{Name: "RSA", Kind: "asymmetric", QuantumVulnerable: true, Risk: algo.RiskHigh}}
	high := scan.Finding{Location: "/srv/a/x.gpg", Format: "OpenPGP message", Risk: algo.RiskHigh, QuantumVulnerable: true, Algorithms: rsa}
	h.s.storeScan(api.Job{AgentID: id, Location: "/srv"}, &scan.Result{Source: "/srv", Summary: scan.Summary{Objects: 1}, Findings: []scan.Finding{high}})
	h.s.storeScan(api.Job{AgentID: id, Location: "/srv/a"}, &scan.Result{Source: "/srv/a", Summary: scan.Summary{Objects: 1}})
	res := &scan.Result{Source: "/srv/a", Summary: scan.Summary{Objects: 1}, Findings: []scan.Finding{
		{Location: "/srv/a/x.gpg", Format: "Source code", Risk: algo.RiskMedium, Algorithms: []algo.Info{{Name: "SHA-1", Kind: "hash", Risk: algo.RiskMedium}}}}}
	h.s.ImportScan("op", res)
	if len(res.Findings) != 0 {
		t.Fatalf("limits changed: %+v", res.Findings)
	}
}
