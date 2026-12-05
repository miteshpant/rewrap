package ee

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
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
	"github.com/miteshpant/rewrap/ee/license"
	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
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
func seedScan(t *testing.T, hs *httptest.Server) {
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
	res := &scan.Result{Source: "/data", Finished: time.Now().UTC(), Score: 20, Summary: scan.Summary{Findings: 1, QuantumVulnerable: 1, ByRisk: map[string]int{"high": 1}},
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

func TestLicense(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	text, err := license.Sign(license.License{Customer: "Acme", Edition: "enterprise", Expires: time.Now().Add(24 * time.Hour), Features: []string{"sso"}}, priv)
	if err != nil {
		t.Fatal(err)
	}
	if st := license.Check(text, pub); st.Status != license.Licensed || st.Customer != "Acme" {
		t.Fatalf("valid license: %+v", st)
	}
	if st := license.Check(text[:len(text)-4]+"AAAA", pub); st.Status != license.Invalid {
		t.Fatalf("tampered license: %+v", st)
	}
	expired, _ := license.Sign(license.License{Customer: "Old", Expires: time.Now().Add(-time.Hour)}, priv)
	if st := license.Check(expired, pub); st.Status != license.Expired {
		t.Fatalf("expired license: %+v", st)
	}
	if st := license.Check("", pub); st.Status != license.Evaluation {
		t.Fatalf("no license: %+v", st)
	}
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if st := license.Check(text, otherPub); st.Status != license.Invalid {
		t.Fatalf("license signed by someone else: %+v", st)
	}

	// The server reports license status.
	lic := filepath.Join(t.TempDir(), "license.txt")
	os.WriteFile(lic, []byte(text), 0o600)
	license.VendorPublicKey = hex.EncodeToString(pub)
	defer func() { license.VendorPublicKey = "" }()
	_, hs := setup(t, Config{LicenseFile: lic})
	code, body := get(t, hs.URL+"/api/v1/ee/license")
	if code != 200 || !strings.Contains(body, `"status":"licensed"`) {
		t.Fatalf("license route: %d %s", code, body)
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
	if _, err := Extensions(Config{SessionTTL: "soon"}); err == nil {
		t.Fatal("bad duration accepted")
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
	req, _ := http.NewRequest("POST", hs.URL+"/api/v1/ee/plan/cbom?vendor=acme", strings.NewReader(`{"bomFormat":"CycloneDX","specVersion":"1.6",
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
}
