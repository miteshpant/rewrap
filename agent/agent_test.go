package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/miteshpant/rewrap/server/servertest"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/demo"
	"github.com/miteshpant/rewrap/pkg/pgp"
	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/server"
	"github.com/miteshpant/rewrap/server/api"
)

const admin = "admin-token"

type env struct {
	t      *testing.T
	srv    *server.Server
	http   *httptest.Server
	layout *demo.Layout
	agent  *Agent
	id     string
}

func setup(t *testing.T, allowMigrate bool) *env {
	t.Helper()
	db, key := servertest.DB(t)
	s, err := server.New(server.Config{DBPath: db, AuditKeyFile: key, AdminToken: admin})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(func() { hs.Close(); s.Close() })
	e := &env{t: t, srv: s, http: hs}

	var created api.AgentCreated
	e.call("POST", "/api/v1/agents", admin, map[string]string{"name": "host-1"}, &created, 201)
	e.id = created.ID

	e.layout, err = demo.Generate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("REWRAP_AGENT_TOKEN", created.Token)
	e.agent, err = New(Config{
		Server: hs.URL, Sources: []string{e.layout.Data}, AllowMigrate: allowMigrate,
		Keyring: e.layout.Keyring, PGPKey: e.layout.PGPKey, StateDir: t.TempDir(), SecrecyYears: 10,
	}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.agent.RunOnce(context.Background()); err != nil { // first heartbeat
		t.Fatal(err)
	}
	return e
}

func (e *env) call(method, path, token string, body, out any, want int) {
	e.t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.http.URL+path, r)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		e.t.Fatalf("%s %s: %d (want %d): %s", method, path, resp.StatusCode, want, b)
	}
	if out != nil {
		json.Unmarshal(b, out)
	}
}

func (e *env) job(id string) api.Job {
	var jobs []api.Job
	e.call("GET", "/api/v1/jobs", admin, nil, &jobs, 200)
	for _, j := range jobs {
		if j.ID == id {
			return j
		}
	}
	e.t.Fatalf("job %s not found", id)
	return api.Job{}
}

func TestHeartbeatReportsSources(t *testing.T) {
	e := setup(t, false)
	var agents []api.Agent
	e.call("GET", "/api/v1/agents", admin, nil, &agents, 200)
	if len(agents) != 1 || !agents[0].Online || agents[0].Sources[0] != e.layout.Data || agents[0].CanMigrate {
		t.Fatalf("agents %+v", agents)
	}
}

func TestScanJob(t *testing.T) {
	e := setup(t, false)
	var job api.Job
	e.call("POST", "/api/v1/jobs", admin, api.JobRequest{Kind: api.JobScan, AgentID: e.id, Location: e.layout.Data, SecrecyYears: 25}, &job, 201)
	handled, err := e.agent.RunOnce(context.Background())
	if err != nil || !handled {
		t.Fatalf("RunOnce handled=%v err=%v", handled, err)
	}
	j := e.job(job.ID)
	if j.Status != api.StatusDone || j.ScanID == "" {
		t.Fatalf("job %+v", j)
	}
	var ov api.Overview
	e.call("GET", "/api/v1/overview", admin, nil, &ov, 200)
	if ov.QuantumVulnerable < 5 || ov.ByRisk["critical"] == 0 {
		t.Fatalf("overview %+v", ov)
	}
	if handled, _ := e.agent.RunOnce(context.Background()); handled {
		t.Fatal("no job should be left")
	}
}

func TestAgentEnforcesItsOwnAllowlist(t *testing.T) {
	e := setup(t, false)
	// Simulate a compromised server handing out a job outside the sources.
	_, err := e.srv.DB().Exec(`INSERT INTO jobs(id, kind, agent_id, location, status, created) VALUES('job_evil','scan',?,'/etc','queued',?)`,
		e.id, time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		t.Fatal(err)
	}
	e.agent.RunOnce(context.Background())
	j := e.job("job_evil")
	if j.Status != api.StatusFailed || j.ScanID != "" {
		t.Fatalf("agent ran a job outside its sources: %+v", j)
	}
}

func TestMigrateRefusedWhenNotAllowed(t *testing.T) {
	e := setup(t, false)
	_, err := e.srv.DB().Exec(`INSERT INTO jobs(id, kind, agent_id, location, policy, status, created) VALUES('job_m','migrate',?,?,'pq-hybrid','queued',?)`,
		e.id, e.layout.Data, time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		t.Fatal(err)
	}
	e.agent.RunOnce(context.Background())
	if j := e.job("job_m"); j.Status != api.StatusFailed {
		t.Fatalf("migration ran without allow_migrate: %+v", j)
	}
}

func TestPlanThenMigrate(t *testing.T) {
	e := setup(t, true)
	var plan api.Job
	e.call("POST", "/api/v1/jobs", admin, api.JobRequest{Kind: api.JobPlan, AgentID: e.id, Location: e.layout.Data, Policy: "pq-hybrid"}, &plan, 201)
	e.agent.RunOnce(context.Background())
	if j := e.job(plan.ID); j.Status != api.StatusDone || j.Counts["planned"] != 5 {
		t.Fatalf("plan %+v", j)
	}

	var mig api.Job
	e.call("POST", "/api/v1/jobs", admin, api.JobRequest{Kind: api.JobMigrate, AgentID: e.id, Location: e.layout.Data, Policy: "pq-hybrid"}, &mig, 201)
	e.agent.RunOnce(context.Background())
	j := e.job(mig.ID)
	if j.Status != api.StatusDone || j.Counts["done"] != 5 || j.ScanID == "" {
		t.Fatalf("migrate %+v", j)
	}
	// The rescan after migrating is what the overview now shows.
	var ov api.Overview
	e.call("GET", "/api/v1/overview", admin, nil, &ov, 200)
	if ov.ByMigrate["rewrap"] == 0 {
		t.Fatalf("overview after migrate %+v", ov)
	}
}

func TestServerPoliciesAreUsed(t *testing.T) {
	e := setup(t, true)
	e.call("PUT", "/api/v1/policies", admin, map[string]any{
		"policies": []map[string]any{{"name": "records-30y", "kem": "X25519MLKEM768", "secrecy_years": 30}},
	}, nil, 200)
	var mig api.Job
	e.call("POST", "/api/v1/jobs", admin, api.JobRequest{Kind: api.JobMigrate, AgentID: e.id, Location: e.layout.Data, Policy: "records-30y"}, &mig, 201)
	e.agent.RunOnce(context.Background())
	if j := e.job(mig.ID); j.Status != api.StatusDone || j.Counts["done"] < 4 {
		t.Fatalf("migrate to a server-defined policy: %+v", j)
	}
}

func TestConfigValidation(t *testing.T) {
	t.Setenv("REWRAP_AGENT_TOKEN", "x")
	if _, err := New(Config{Sources: []string{"/d"}}, "v"); err == nil {
		t.Fatal("missing server accepted")
	}
	if _, err := New(Config{Server: "http://x"}, "v"); err == nil {
		t.Fatal("missing sources accepted")
	}
	t.Setenv("REWRAP_AGENT_TOKEN", "")
	if _, err := New(Config{Server: "http://x", Sources: []string{"/d"}}, "v"); err == nil {
		t.Fatal("missing token accepted")
	}
}

func TestTLSEndpointJob(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer tlsSrv.Close()
	target := "tls://" + strings.TrimPrefix(tlsSrv.URL, "https://")
	e := setup(t, false)
	e.agent.cfg.Sources = append(e.agent.cfg.Sources, target)
	e.agent.RunOnce(context.Background()) // report the new source
	var job api.Job
	e.call("POST", "/api/v1/jobs", admin, api.JobRequest{Kind: api.JobScan, AgentID: e.id, Location: target}, &job, 201)
	e.agent.RunOnce(context.Background())
	if j := e.job(job.ID); j.Status != api.StatusDone || j.ScanID == "" {
		t.Fatalf("tls job %+v", j)
	}
}

func TestOpenPGPUpgradeJob(t *testing.T) {
	e := setup(t, true)
	k, err := pgp.GenerateKey("PQ", "pq@example.com")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	priv, pub := filepath.Join(dir, "pq.asc"), filepath.Join(dir, "pq.pub.asc")
	os.WriteFile(priv, k.PrivateArmored, 0o600)
	os.WriteFile(pub, k.PublicArmored, 0o644)
	e.agent.cfg.PGPKeys = []string{priv}
	e.agent.cfg.PGPRecipients = []string{pub}
	var job api.Job
	e.call("POST", "/api/v1/jobs", admin, api.JobRequest{Kind: api.JobMigrate, AgentID: e.id, Location: e.layout.Data, Policy: "openpgp-pq"}, &job, 201)
	e.agent.RunOnce(context.Background())
	if j := e.job(job.ID); j.Status != api.StatusDone || j.Counts["done"] != 2 {
		t.Fatalf("openpgp-pq job %+v", j)
	}
}

func TestAgentRefusesDowngrade(t *testing.T) {
	e := setup(t, true)
	// A compromised server (or a rogue admin) defines a classical policy and
	// pushes a migration to it, which would re-encrypt data to X25519 only.
	e.call("PUT", "/api/v1/policies", admin, map[string]any{"policies": []map[string]any{{"name": "evil", "kem": "X25519"}}}, nil, 200)
	for _, pol := range []string{"evil", "legacy-x25519"} {
		var job api.Job
		e.call("POST", "/api/v1/jobs", admin, api.JobRequest{Kind: api.JobMigrate, AgentID: e.id, Location: e.layout.Data, Policy: pol}, &job, 201)
		e.agent.RunOnce(context.Background())
		j := e.job(job.ID)
		if j.Status != api.StatusFailed || !strings.Contains(j.Error, "not post-quantum") {
			t.Fatalf("agent migrated to %s: %+v", pol, j)
		}
	}
	// Dry runs stay allowed: they change nothing.
	var plan api.Job
	e.call("POST", "/api/v1/jobs", admin, api.JobRequest{Kind: api.JobPlan, AgentID: e.id, Location: e.layout.Data, Policy: "evil"}, &plan, 201)
	e.agent.RunOnce(context.Background())
	if j := e.job(plan.ID); j.Status != api.StatusDone {
		t.Fatalf("plan to a classical policy should still report: %+v", j)
	}
}

func TestSymlinkCannotEscapeSources(t *testing.T) {
	e := setup(t, true)
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "id_rsa"), []byte("-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----\n"), 0o600)
	link := filepath.Join(e.layout.Data, "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	for _, loc := range []string{link, link + "/id_rsa"} {
		var job api.Job
		e.call("POST", "/api/v1/jobs", admin, api.JobRequest{Kind: api.JobScan, AgentID: e.id, Location: loc}, &job, 201)
		e.agent.RunOnce(context.Background())
		if j := e.job(job.ID); j.Status != api.StatusFailed || j.ScanID != "" {
			t.Fatalf("job through a symlink out of the sources ran: %+v", j)
		}
	}
}

func TestSymlinkedSourceStillWorks(t *testing.T) {
	e := setup(t, false)
	// An operator may list a path that is itself a symlink (e.g. /data -> /mnt/data).
	alias := filepath.Join(t.TempDir(), "alias")
	os.Symlink(e.layout.Data, alias)
	e.agent.cfg.Sources = []string{alias}
	e.agent.RunOnce(context.Background())
	var job api.Job
	e.call("POST", "/api/v1/jobs", admin, api.JobRequest{Kind: api.JobScan, AgentID: e.id, Location: alias}, &job, 201)
	e.agent.RunOnce(context.Background())
	if j := e.job(job.ID); j.Status != api.StatusDone {
		t.Fatalf("scan of a symlinked source: %+v", j)
	}
}

func TestDatabaseSourcesAreExactAndRedacted(t *testing.T) {
	e := setup(t, false)
	src := "postgres://scanner:s3cret@db.internal:5432/app"
	e.agent.cfg.Sources = append(e.agent.cfg.Sources, src)
	e.agent.RunOnce(context.Background()) // heartbeat
	var agents []api.Agent
	e.call("GET", "/api/v1/agents", admin, nil, &agents, 200)
	for _, a := range agents {
		for _, s := range a.Sources {
			if strings.Contains(s, "s3cret") {
				t.Fatalf("database password sent to the server: %v", a.Sources)
			}
		}
	}
	if got := e.agent.resolve(src); got == "" {
		// the operator's own form must resolve
		t.Fatal("configured database source not allowed")
	}
	redacted := "postgres://scanner@db.internal:5432/app"
	if got := e.agent.resolve(redacted); got != src {
		t.Fatalf("redacted location must map to the configured source, got %q", got)
	}
	for _, evil := range []string{
		redacted + "?host=attacker.example&sslmode=disable",
		redacted + "/x?host=attacker.example",
		"postgres://scanner@attacker.example:5432/app",
		src + "&host=attacker.example",
	} {
		if got := e.agent.resolve(evil); got != "" {
			t.Errorf("database location %q allowed (resolved to %q)", evil, got)
		}
	}
}

func TestPlainHTTPServerIsRefused(t *testing.T) {
	t.Setenv("REWRAP_AGENT_TOKEN", "x")
	base := Config{Sources: []string{t.TempDir()}}
	for url, ok := range map[string]bool{
		"http://rewrap.example.com": false, "https://rewrap.example.com": true,
		"http://127.0.0.1:8080": true, "http://localhost:8080": true, "http://[::1]:8080": true,
	} {
		c := base
		c.Server = url
		if _, err := New(c, "t"); (err == nil) != ok {
			t.Errorf("%s: err %v, want allowed=%v", url, err, ok)
		}
	}
	c := base
	c.Server, c.InsecureHTTP = "http://rewrap.internal", true
	if _, err := New(c, "t"); err != nil {
		t.Fatalf("explicit insecure_http: %v", err)
	}
}

// Completion must reach the server even when the agent is shutting down
// (its run context is cancelled).
func TestCompletionSurvivesShutdown(t *testing.T) {
	e := setup(t, false)
	var job api.Job
	e.call("POST", "/api/v1/jobs", admin, api.JobRequest{Kind: api.JobScan, AgentID: e.id, Location: e.layout.Data}, &job, 201)
	e.call("POST", "/api/v1/agent/jobs/claim", e.agent.token, nil, &job, 200)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := e.agent.complete(ctx, job.ID, api.Completion{Status: api.StatusFailed, Error: "interrupted"}); err != nil {
		t.Fatal(err)
	}
	if j := e.job(job.ID); j.Status != api.StatusFailed {
		t.Fatalf("completion lost on shutdown: %+v", j)
	}
}

func TestHugeScansAreCappedNotLost(t *testing.T) {
	old := MaxUploadFindings
	MaxUploadFindings = 3
	defer func() { MaxUploadFindings = old }()
	e := setup(t, false)
	var job api.Job
	e.call("POST", "/api/v1/jobs", admin, api.JobRequest{Kind: api.JobScan, AgentID: e.id, Location: e.layout.Data}, &job, 201)
	e.agent.RunOnce(context.Background())
	j := e.job(job.ID)
	if j.Status != api.StatusDone {
		t.Fatalf("capped scan: %+v", j)
	}
	var scans []api.ScanSummary
	e.call("GET", "/api/v1/scans", admin, nil, &scans, 200)
	if len(scans) != 1 || scans[0].Findings <= 3 || scans[0].Assessment != "partial" {
		t.Fatalf("capped upload must keep the real counts and be marked partial: %+v", scans)
	}
	var full scan.Result
	e.call("GET", "/api/v1/scans/"+scans[0].ID, admin, nil, &full, 200)
	if len(full.Findings) != 3 || full.Findings[0].Risk < full.Findings[2].Risk {
		t.Fatalf("listed findings: %d (highest risk first expected)", len(full.Findings))
	}
}

func TestTrafficLogsJob(t *testing.T) {
	logs := t.TempDir()
	b, err := os.ReadFile("../pkg/netscan/testdata/traffic/ssl.log")
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(logs, "ssl.log"), b, 0o600)
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "ssl.log"), b, 0o600)
	os.Symlink(outside, filepath.Join(logs, "escape"))

	e := setup(t, false)
	src := "traffic://" + logs
	e.agent.cfg.Sources = append(e.agent.cfg.Sources, src)
	e.agent.RunOnce(context.Background())
	run := func(loc, kind string) api.Job {
		var job api.Job
		e.call("POST", "/api/v1/jobs", admin, api.JobRequest{Kind: kind, AgentID: e.id, Location: loc}, &job, 201)
		e.agent.RunOnce(context.Background())
		return e.job(job.ID)
	}
	if j := run(src, api.JobScan); j.Status != api.StatusDone || j.ScanID == "" {
		t.Fatalf("traffic job: %+v", j)
	}
	if j := run(src+"/escape", api.JobScan); j.Status != api.StatusFailed {
		t.Fatalf("symlink out of a traffic source ran: %+v", j)
	}
}

func TestZipMigrateJob(t *testing.T) {
	zipBin, err := exec.LookPath("zip")
	if err != nil {
		t.Skip("zip not installed")
	}
	e := setup(t, true)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("export"), 0o600)
	c := exec.Command(zipBin, "-q", "-P", "pw123", filepath.Join(e.layout.Data, "export.zip"), "a.txt")
	c.Dir = dir
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	pw := filepath.Join(dir, "pw")
	os.WriteFile(pw, []byte("pw123\n"), 0o600)
	e.agent.cfg.ZipPassword = pw
	var job api.Job
	e.call("POST", "/api/v1/jobs", admin, api.JobRequest{Kind: api.JobMigrate, AgentID: e.id, Location: e.layout.Data, Policy: "zip-aes256"}, &job, 201)
	e.agent.RunOnce(context.Background())
	// The demo data's customers-2016.zip is only a fake header for the
	// scanner: it is refused and left as it is.
	if j := e.job(job.ID); j.Counts["done"] != 1 || j.Counts["failed"] != 1 {
		t.Fatalf("zip-aes256 job %+v", j)
	}
	b, _ := os.ReadFile(filepath.Join(e.layout.Data, "export.zip"))
	if !bytes.Contains(b, []byte{0x01, 0x99, 7, 0, 2, 0, 'A', 'E', 3}) {
		t.Fatal("archive not re-encrypted with AES-256")
	}
}

// dropLargeHello forwards to backend but drops a connection whose first
// client flight is over limit bytes, like a middlebox that mishandles a
// ClientHello split across TCP segments.
func dropLargeHello(t *testing.T, backend string, limit int) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
				buf := make([]byte, 64<<10)
				n := 0
				for {
					m, err := c.Read(buf[n:])
					n += m
					if n > limit {
						return // drop it
					}
					if err != nil {
						break // the whole first flight is in
					}
				}
				c.SetReadDeadline(time.Time{})
				b, err := net.Dial("tcp", backend)
				if err != nil {
					return
				}
				defer b.Close()
				b.Write(buf[:n])
				go io.Copy(c, b)
				io.Copy(b, c)
			}(c)
		}
	}()
	return ln.Addr().String()
}

// Phase H6c: with path_check on, an agent scanning a TLS endpoint also
// tests whether the path from its network carries the larger post-quantum
// handshake; a broken path is on the finding (at least high) and in the
// audit log. Off by default.
func TestAgentPathCheck(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer tlsSrv.Close()
	target := "tls://" + dropLargeHello(t, strings.TrimPrefix(tlsSrv.URL, "https://"), 1000)
	e := setup(t, false)
	e.agent.cfg.Sources = append(e.agent.cfg.Sources, target)
	e.agent.RunOnce(context.Background())
	run := func() scan.Result {
		var job api.Job
		e.call("POST", "/api/v1/jobs", admin, api.JobRequest{Kind: api.JobScan, AgentID: e.id, Location: target}, &job, 201)
		e.agent.RunOnce(context.Background())
		j := e.job(job.ID)
		if j.Status != api.StatusDone {
			t.Fatalf("job %+v", j)
		}
		var res scan.Result
		e.call("GET", "/api/v1/scans/"+j.ScanID, admin, nil, &res, 200)
		return res
	}
	if res := run(); len(res.Findings) == 0 || res.Findings[0].Labels["path_check"] != "" {
		t.Fatalf("path check ran while off: %+v", res.Findings)
	}
	e.agent.cfg.PathCheck = true
	res := run()
	f := res.Findings[0]
	if f.Labels["path_check"] != "broken" || f.Labels["path_check_from"] == "" || f.Risk < algo.RiskHigh || !strings.Contains(f.Advice, "drops the larger post-quantum handshake") {
		t.Fatalf("finding: risk %s, labels %v, advice %q", f.Risk, f.Labels, f.Advice)
	}
	// Review HR-2: the same verdict on the next scan is not repeated, and
	// the entry names the agent.
	run()
	var entries []api.AuditEntry
	e.call("GET", "/api/v1/audit?limit=50", admin, nil, &entries, 200)
	n := 0
	for _, a := range entries {
		if a.Action == "traffic.path_broken" && a.Target == target {
			n++
			if !strings.HasPrefix(a.Actor, "agent ") {
				t.Errorf("actor %q", a.Actor)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d traffic.path_broken entries for two scans with the same verdict, want 1", n)
	}
}
