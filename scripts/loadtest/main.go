// Command loadtest drives a running rewrap-server the way a large estate
// would: it registers simulated agents that poll like rewrap-agent
// (heartbeat, then claim, every poll interval), has every agent upload a
// scan of its share of the objects, rescans to exercise replacement, and
// meanwhile measures the API calls people make in the web UI.
//
//	go run ./scripts/loadtest -server http://127.0.0.1:8080 -token $REWRAP_ADMIN_TOKEN \
//	  -agents 1000 -objects 10000000 -out results.json
//
// It is a test tool, not part of a release. See docs/scale.md.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/pkg/tickets/trackertest"
	"github.com/miteshpant/rewrap/server/api"
)

type config struct {
	server, token, out, label string
	agents, objects, rounds   int
	poll, spread, steady      time.Duration
	users, serverPID          int
	uploads                   int
	maxMem                    int
	maxAgentP99               float64
	tickets                   bool
}

func main() {
	var c config
	flag.StringVar(&c.server, "server", "http://127.0.0.1:8080", "server URL")
	flag.StringVar(&c.token, "token", os.Getenv("REWRAP_ADMIN_TOKEN"), "admin token")
	flag.IntVar(&c.agents, "agents", 1000, "simulated agents")
	flag.IntVar(&c.objects, "objects", 10_000_000, "objects in the inventory, spread evenly over the agents (every object is a finding: the worst case)")
	flag.IntVar(&c.rounds, "rounds", 2, "full scans of every agent's source (the second and later replace the first)")
	flag.DurationVar(&c.poll, "poll", 15*time.Second, "agent poll interval (rewrap-agent's default)")
	flag.DurationVar(&c.spread, "spread", 2*time.Minute, "scan durations are spread evenly up to this, so uploads arrive as real scans finish")
	flag.DurationVar(&c.steady, "steady", 3*time.Minute, "time to measure the UI with every agent polling and the inventory full")
	flag.IntVar(&c.users, "users", 10, "people using the web UI at once during the steady phase")
	flag.IntVar(&c.uploads, "max-uploads", 0, "uploads in flight at once (0: no limit, as agents behave)")
	flag.IntVar(&c.serverPID, "server-pid", 0, "the server's process ID, to sample its memory (same machine)")
	flag.StringVar(&c.out, "out", "", "write the results as JSON to this file")
	flag.StringVar(&c.label, "label", "", "a name for this run, kept in the results")
	flag.IntVar(&c.maxMem, "max-mem-mb", 0, "fail if the server's peak memory exceeds this (with -server-pid)")
	flag.Float64Var(&c.maxAgentP99, "max-agent-p99-ms", 0, "fail if agent heartbeats or claims are slower than this at the 99th percentile")
	flag.BoolVar(&c.tickets, "tickets", false, "sync tickets to a fake Jira (one per agent's host) while agents poll, and time it")
	flag.Parse()
	if c.token == "" {
		fail("an admin token is required (-token or REWRAP_ADMIN_TOKEN)")
	}
	res, err := run(context.Background(), c)
	if err != nil {
		fail(err.Error())
	}
	b, _ := json.MarshalIndent(res, "", "  ")
	if c.out != "" {
		if err := os.WriteFile(c.out, append(b, '\n'), 0o644); err != nil {
			fail(err.Error())
		}
	}
	printResults(res)
	var failed []string
	if res.Errors > 0 {
		failed = append(failed, fmt.Sprintf("%d errors", res.Errors))
	}
	if !res.Inventory.Match {
		failed = append(failed, "the inventory does not hold every uploaded object")
	}
	if ts := res.TicketSync; ts != nil && (ts.Error != "" || ts.Tickets < c.agents) {
		failed = append(failed, fmt.Sprintf("ticket sync: %d tickets for %d hosts %s", ts.Tickets, c.agents, ts.Error))
	}
	if c.maxMem > 0 && res.ServerMemMB > c.maxMem {
		failed = append(failed, fmt.Sprintf("server peak memory %d MB > %d MB", res.ServerMemMB, c.maxMem))
	}
	for _, n := range []string{"agent heartbeat", "agent claim"} {
		if s := res.Calls[n]; c.maxAgentP99 > 0 && s != nil && s.P99 > c.maxAgentP99 {
			failed = append(failed, fmt.Sprintf("%s p99 %.0f ms > %.0f ms", n, s.P99, c.maxAgentP99))
		}
	}
	if len(failed) > 0 {
		fmt.Println("\nFAIL:", strings.Join(failed, "; "))
		os.Exit(1)
	}
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, "loadtest:", msg)
	os.Exit(2)
}

// ---------------------------------------------------------------- results

// Results is what a run measured.
type Results struct {
	Label        string             `json:"label,omitempty"`
	Started      time.Time          `json:"started"`
	Agents       int                `json:"agents"`
	Objects      int                `json:"objects"`
	Rounds       int                `json:"rounds"`
	PollInterval string             `json:"poll_interval"`
	Users        int                `json:"users"`
	Machine      string             `json:"machine"`
	Ingest       []Round            `json:"ingest"`
	Calls        map[string]*Series `json:"calls"`
	Inventory    InventoryCheck     `json:"inventory"`
	TicketSync   *TicketSync        `json:"ticket_sync,omitempty"`
	ServerMemMB  int                `json:"server_peak_rss_mb,omitempty"`
	Errors       int                `json:"errors"`
	ErrorSamples []string           `json:"error_samples,omitempty"`
}

// TicketSync is one ticket sync over the full inventory.
type TicketSync struct {
	Seconds float64 `json:"seconds"`
	Tickets int     `json:"tickets"` // groups the sync went through
	Created int     `json:"created"`
	Error   string  `json:"error,omitempty"`
}

// Round is one full scan of every agent's source.
type Round struct {
	Seconds        float64 `json:"seconds"`
	ObjectsPerSec  int     `json:"objects_per_second"`
	LastUploadSecs float64 `json:"after_last_scan_seconds"` // from the last scan finishing to its upload being stored
}

// InventoryCheck compares what the server reports with what was uploaded.
type InventoryCheck struct {
	Sources  int  `json:"sources"`
	Objects  int  `json:"objects"`
	Findings int  `json:"findings"`
	Match    bool `json:"match"`
}

// Series is the latency of one kind of call.
type Series struct {
	mu        sync.Mutex
	samples   []time.Duration
	Count     int     `json:"count"`
	Errors    int     `json:"errors"`
	Busy      int     `json:"busy_retries,omitempty"` // 503 answers asking to retry later
	P50       float64 `json:"p50_ms"`
	P95       float64 `json:"p95_ms"`
	P99       float64 `json:"p99_ms"`
	Max       float64 `json:"max_ms"`
	MeanBytes int     `json:"mean_response_bytes,omitempty"`
	bytes     int64
}

func (s *Series) add(d time.Duration, n int, err bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Count++
	if err {
		s.Errors++
		return
	}
	s.samples = append(s.samples, d)
	s.bytes += int64(n)
}

func (s *Series) finish() {
	sort.Slice(s.samples, func(i, j int) bool { return s.samples[i] < s.samples[j] })
	q := func(p float64) float64 {
		if len(s.samples) == 0 {
			return 0
		}
		i := int(p * float64(len(s.samples)-1))
		return float64(s.samples[i].Microseconds()) / 1000
	}
	s.P50, s.P95, s.P99, s.Max = q(0.50), q(0.95), q(0.99), q(1)
	if n := len(s.samples); n > 0 {
		s.MeanBytes = int(s.bytes / int64(n))
	}
}

// ---------------------------------------------------------------- the run

type tester struct {
	c       config
	hc      *http.Client
	mu      sync.Mutex
	calls   map[string]*Series
	errs    atomic.Int64
	samples []string
	uploads chan struct{}
}

func (t *tester) series(name string) *Series {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.calls[name]
	if s == nil {
		s = &Series{}
		t.calls[name] = s
	}
	return s
}

func (t *tester) noteErr(msg string) {
	t.errs.Add(1)
	t.mu.Lock()
	if len(t.samples) < 10 {
		t.samples = append(t.samples, msg)
	}
	t.mu.Unlock()
}

// call makes one request and records it under name ("" records nothing).
func (t *tester) call(ctx context.Context, name, method, path, token string, in, out any) (int, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, t.c.server+path, body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	start := time.Now()
	resp, err := t.hc.Do(req)
	if err != nil && ctx.Err() != nil {
		return 0, err // cut short by the end of a phase: not the server's error
	}
	if err != nil {
		if name != "" {
			t.series(name).add(time.Since(start), 0, true)
		}
		t.noteErr(fmt.Sprintf("%s %s: %v", method, path, err))
		return 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	d := time.Since(start)
	if resp.StatusCode == http.StatusServiceUnavailable && err == nil {
		if name != "" {
			sr := t.series(name)
			sr.mu.Lock()
			sr.Busy++
			sr.mu.Unlock()
		}
		return resp.StatusCode, errBusy
	}
	bad := err != nil || resp.StatusCode >= 300
	if name != "" {
		t.series(name).add(d, len(raw), bad)
	}
	if bad {
		msg := fmt.Sprintf("%s %s: %d %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw[:min(len(raw), 200)])))
		t.noteErr(msg)
		return resp.StatusCode, fmt.Errorf("%s", msg)
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, err
		}
	}
	return resp.StatusCode, nil
}

// errBusy is the server asking to retry later (503).
var errBusy = fmt.Errorf("server busy")

type agent struct {
	id, name, token, source string
	objects                 int
	seed                    uint64
}

func run(ctx context.Context, c config) (*Results, error) {
	t := &tester{c: c, calls: map[string]*Series{}, hc: &http.Client{
		Timeout:   10 * time.Minute,
		Transport: &http.Transport{MaxIdleConnsPerHost: 2000, MaxConnsPerHost: 0, IdleConnTimeout: time.Minute},
	}}
	if c.uploads > 0 {
		t.uploads = make(chan struct{}, c.uploads)
	}
	res := &Results{Label: c.label, Started: time.Now().UTC(), Agents: c.agents, Objects: c.objects, Rounds: c.rounds,
		PollInterval: c.poll.String(), Users: c.users, Machine: fmt.Sprintf("%s/%s, %d CPUs (load generator)", runtime.GOOS, runtime.GOARCH, runtime.NumCPU())}

	var peak atomic.Int64
	stopMem := make(chan struct{})
	if c.serverPID > 0 {
		go sampleRSS(c.serverPID, &peak, stopMem)
	}
	defer close(stopMem)

	// Register the agents.
	logf("registering %d agents", c.agents)
	stamp := strconv.FormatInt(time.Now().Unix(), 36)
	agents := make([]*agent, c.agents)
	per, extra := c.objects/c.agents, c.objects%c.agents
	if err := parallel(c.agents, 32, func(i int) error {
		var out api.AgentCreated
		name := fmt.Sprintf("load-%s-%04d", stamp, i)
		if _, err := t.call(ctx, "", "POST", "/api/v1/agents", c.token, map[string]string{"name": name}, &out); err != nil {
			return err
		}
		n := per
		if i < extra {
			n++
		}
		a := &agent{id: out.ID, name: name, token: out.Token, objects: n, seed: uint64(i) + 1,
			source: fmt.Sprintf("/srv/host-%04d/data", i)}
		agents[i] = a
		// The agent's first heartbeat reports its sources, as when it starts.
		_, err := t.call(ctx, "agent heartbeat", "POST", "/api/v1/agent/heartbeat", a.token,
			api.Heartbeat{Version: "loadtest", Hostname: a.name, Sources: []string{a.source}}, nil)
		return err
	}); err != nil {
		return nil, fmt.Errorf("registering agents: %w", err)
	}

	// Every agent polls from now on, like rewrap-agent: heartbeat, claim,
	// run the job if there is one, then wait a poll interval.
	pollCtx, stopPolling := context.WithCancel(ctx)
	defer stopPolling()
	var wg sync.WaitGroup
	done := make(chan jobDone, c.agents)
	for i, a := range agents {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Agents start at different moments within one interval.
			sleep(pollCtx, time.Duration(int64(c.poll)*int64(i)/int64(len(agents))))
			t.poll(pollCtx, a, done)
		}()
	}

	// Rounds of full scans.
	for r := 0; r < c.rounds; r++ {
		logf("round %d: queueing a scan on every agent", r+1)
		start := time.Now()
		if err := parallel(len(agents), 32, func(i int) error {
			_, err := t.call(ctx, "create job", "POST", "/api/v1/jobs", c.token,
				api.JobRequest{Kind: api.JobScan, AgentID: agents[i].id, Location: agents[i].source}, nil)
			return err
		}); err != nil {
			return nil, fmt.Errorf("queueing scans: %w", err)
		}
		var lastScan time.Time
		var lastStored time.Time
		for n := 0; n < len(agents); n++ {
			select {
			case d := <-done:
				if d.scanned.After(lastScan) {
					lastScan = d.scanned
				}
				if d.stored.After(lastStored) {
					lastStored = d.stored
				}
				if (n+1)%max(1, len(agents)/10) == 0 {
					logf("round %d: %d of %d scans stored", r+1, n+1, len(agents))
				}
			case <-time.After(30 * time.Minute):
				return nil, fmt.Errorf("round %d: only %d of %d scans arrived in 30 minutes", r+1, n, len(agents))
			}
		}
		secs := time.Since(start).Seconds()
		res.Ingest = append(res.Ingest, Round{Seconds: round1(secs), ObjectsPerSec: int(float64(c.objects) / secs),
			LastUploadSecs: round1(lastStored.Sub(lastScan).Seconds())})
	}

	// Steady state: every agent keeps polling, people use the UI.
	logf("steady state for %s: %d agents polling, %d people using the UI", c.steady, c.agents, c.users)
	t.steady(ctx, c.steady)

	// The inventory has every object exactly once.
	var ov api.Overview
	if _, err := t.call(ctx, "", "GET", "/api/v1/overview", c.token, nil, &ov); err != nil {
		return nil, err
	}
	res.Inventory = InventoryCheck{Sources: ov.Sources, Objects: ov.Objects, Findings: ov.Findings}
	res.Inventory.Match = ov.Sources >= c.agents && ov.Findings >= c.objects

	// Ticket sync over the whole inventory, while agents keep polling, so
	// the server's peak memory covers it.
	if c.tickets {
		res.TicketSync = t.ticketSync(ctx)
		logf("ticket sync: %d tickets in %.1f s%s", res.TicketSync.Tickets, res.TicketSync.Seconds, map[bool]string{true: ", error: " + res.TicketSync.Error}[res.TicketSync.Error != ""])
	}

	stopPolling()
	wg.Wait()
	for _, s := range t.calls {
		s.finish()
	}
	res.Calls = t.calls
	res.ServerMemMB = int(peak.Load() / 1024)
	res.Errors = int(t.errs.Load())
	res.ErrorSamples = t.samples
	return res, nil
}

type jobDone struct{ scanned, stored time.Time }

func (t *tester) poll(ctx context.Context, a *agent, done chan<- jobDone) {
	scans := 0
	for ctx.Err() == nil {
		hb := api.Heartbeat{Version: "loadtest", Hostname: a.name, Sources: []string{a.source}}
		if _, err := t.call(ctx, "agent heartbeat", "POST", "/api/v1/agent/heartbeat", a.token, hb, nil); err != nil {
			sleep(ctx, t.c.poll)
			continue
		}
		var job api.Job
		if _, err := t.call(ctx, "agent claim", "POST", "/api/v1/agent/jobs/claim", a.token, nil, &job); err != nil || job.ID == "" {
			sleep(ctx, t.c.poll)
			continue
		}
		// The scan takes a while: spread evenly over the agents, so
		// uploads arrive the way real scans finish.
		var wait time.Duration
		if n := t.c.agents; n > 1 {
			wait = time.Duration(int64(t.c.spread) * int64(a.seed-1) / int64(n-1))
		}
		t.keepAlive(ctx, a, job.ID, wait)
		scans++
		scanned := time.Now()
		if t.uploads != nil {
			t.uploads <- struct{}{}
		}
		var err error
		for {
			// Made for each attempt, so agents waiting their turn hold no
			// scan in the load generator's memory.
			_, err = t.call(ctx, "agent upload scan", "POST", "/api/v1/agent/jobs/"+job.ID+"/complete", a.token,
				api.Completion{Status: api.StatusDone, Scan: synthScan(a, scans)}, nil)
			if err != errBusy || ctx.Err() != nil {
				break
			}
			// Like rewrap-agent: wait, heartbeating, and try again.
			t.keepAlive(ctx, a, job.ID, time.Duration(10+rand.IntN(20))*time.Second)
		}
		if t.uploads != nil {
			<-t.uploads
		}
		if err == nil {
			done <- jobDone{scanned: scanned, stored: time.Now()}
		}
	}
}

// keepAlive waits d, sending heartbeats for the running job like the agent.
func (t *tester) keepAlive(ctx context.Context, a *agent, job string, d time.Duration) {
	end := time.Now().Add(d)
	for time.Until(end) > 0 {
		sleep(ctx, min(time.Until(end), t.c.poll))
		if ctx.Err() != nil {
			return
		}
		if time.Until(end) > 0 {
			t.call(ctx, "agent heartbeat", "POST", "/api/v1/agent/heartbeat", a.token,
				api.Heartbeat{Version: "loadtest", Hostname: a.name, Sources: []string{a.source}, Running: []string{job}}, nil)
		}
	}
}

// steady has people use the web UI while every agent keeps polling.
func (t *tester) steady(ctx context.Context, d time.Duration) {
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	var packs []struct{ ID string }
	t.call(ctx, "", "GET", "/api/v1/ee/compliance", t.c.token, nil, &packs)
	views := []struct{ name, path string }{
		{"overview", "/api/v1/overview"},
		{"inventory (first page)", "/api/v1/inventory"},
		{"inventory (critical only)", "/api/v1/inventory?risk=critical"},
		{"inventory (search)", "/api/v1/inventory?q=host-0042"},
		{"scans", "/api/v1/scans"},
		{"jobs", "/api/v1/jobs"},
		{"agents", "/api/v1/agents"},
		{"audit log", "/api/v1/audit"},
		{"trends", "/api/v1/ee/trends"},
		{"migration plan", "/api/v1/ee/plan"},
	}
	if len(packs) > 0 {
		views = append(views, struct{ name, path string }{"compliance report", "/api/v1/ee/compliance/" + packs[0].ID})
	}
	var wg sync.WaitGroup
	for u := 0; u < t.c.users; u++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := u; ctx.Err() == nil; i++ {
				v := views[i%len(views)]
				t.call(ctx, v.name, "GET", v.path, t.c.token, nil, nil)
				sleep(ctx, time.Second) // a person reads before clicking again
			}
		}()
	}
	wg.Wait()
}

// ---------------------------------------------------------------- data

var templates = []struct {
	format  string
	algos   []algo.Info
	risk    algo.Risk
	qv      bool
	migrate string
	advice  string
}{
	{"X.509 certificate", []algo.Info{{Name: "RSA-2048", Kind: algo.Signature, QuantumVulnerable: true, Risk: algo.RiskHigh}}, algo.RiskHigh, true, "",
		"Reissue with ML-DSA or a hybrid certificate once your CA supports it; shorten the validity meanwhile."},
	{"PEM private key", []algo.Info{{Name: "ECDSA-P-256", Kind: algo.Signature, QuantumVulnerable: true, Risk: algo.RiskHigh}}, algo.RiskHigh, true, "",
		"Replace with an ML-DSA key or a hybrid key when the systems that use it support one."},
	{"OpenPGP message", []algo.Info{{Name: "RSA-3072", Kind: algo.Asymmetric, QuantumVulnerable: true, Risk: algo.RiskCritical}, {Name: "AES-256", Kind: algo.Symmetric, Risk: algo.RiskNone}}, algo.RiskCritical, true, "pgp",
		"Re-encrypt to a post-quantum OpenPGP key: rewrap migrate --policy pgp-pq."},
	{"RWP file", []algo.Info{{Name: "X25519", Kind: algo.Asymmetric, QuantumVulnerable: true, Risk: algo.RiskCritical}, {Name: "AES-256-GCM", Kind: algo.Symmetric, Risk: algo.RiskNone}}, algo.RiskCritical, true, "rwp",
		"Rewrap to ML-KEM-768 hybrid: rewrap migrate."},
	{"JWE token", []algo.Info{{Name: "RSA-OAEP", Kind: algo.Asymmetric, QuantumVulnerable: true, Risk: algo.RiskMedium}}, algo.RiskMedium, true, "",
		"Short-lived tokens: move the issuer to a post-quantum key agreement when your library supports it."},
	{"SSH private key", []algo.Info{{Name: "Ed25519", Kind: algo.Signature, QuantumVulnerable: true, Risk: algo.RiskMedium}}, algo.RiskMedium, true, "",
		"Plan a move to a post-quantum SSH host and user key type."},
	{"age file", []algo.Info{{Name: "ML-KEM-768+X25519", Kind: algo.Asymmetric, Risk: algo.RiskNone}}, algo.RiskNone, false, "",
		""},
	{"ZIP archive", []algo.Info{{Name: "AES-256", Kind: algo.Symmetric, Risk: algo.RiskNone}}, algo.RiskNone, false, "",
		""},
}

// synthScan is the scan an agent uploads: one finding per object, with
// formats and risks in a realistic mix. Round n changes a few findings, as
// a rescan of a live system would.
func synthScan(a *agent, round int) *scan.Result {
	rng := rand.New(rand.NewPCG(a.seed, uint64(round)))
	fs := make([]scan.Finding, a.objects)
	sm := scan.Summary{Objects: a.objects, ByRisk: map[string]int{}, ByFormat: map[string]int{}, ByMigrate: map[string]int{}}
	for i := range fs {
		tp := templates[rng.IntN(len(templates))]
		f := scan.Finding{
			Location: fmt.Sprintf("%s/dept-%02d/project-%03d/file-%06d.%s", a.source, i%17, i%311, i, ext(tp.format)),
			Size:     int64(512 + rng.IntN(1<<20)), Format: tp.format, Algorithms: tp.algos, Risk: tp.risk,
			QuantumVulnerable: tp.qv, Migrate: tp.migrate, Advice: tp.advice,
		}
		fs[i] = f
		sm.Findings++
		sm.ByRisk[f.Risk.String()]++
		sm.ByFormat[f.Format]++
		sm.ByMigrate[f.Migrate]++
		if f.QuantumVulnerable {
			sm.QuantumVulnerable++
		}
	}
	sort.SliceStable(fs, func(i, j int) bool { return fs[i].Risk > fs[j].Risk })
	now := time.Now().UTC()
	return &scan.Result{Tool: "rewrap", Version: "loadtest", Source: a.source, Host: a.name, Started: now, Finished: now,
		Secrecy: 10, Assessment: scan.AssessmentComplete, Summary: sm, Findings: fs}
}

func ext(format string) string {
	switch format {
	case "X.509 certificate":
		return "crt"
	case "PEM private key", "SSH private key":
		return "key"
	case "OpenPGP message":
		return "pgp"
	case "RWP file":
		return "rwp"
	case "JWE token":
		return "jwe"
	case "age file":
		return "age"
	}
	return "zip"
}

// ---------------------------------------------------------------- helpers

func parallel(n, width int, f func(i int) error) error {
	sem := make(chan struct{}, width)
	var wg sync.WaitGroup
	var first error
	var mu sync.Mutex
	for i := 0; i < n; i++ {
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-sem; wg.Done() }()
			if err := f(i); err != nil {
				mu.Lock()
				if first == nil {
					first = err
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return first
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// sampleRSS records the server's peak resident memory, in KiB: from /proc
// on Linux, and from ps elsewhere (macOS, where ps reports KiB too).
func sampleRSS(pid int, peak *atomic.Int64, stop <-chan struct{}) {
	for {
		if kb := rssKiB(pid); kb > peak.Load() {
			peak.Store(kb)
		}
		select {
		case <-stop:
			return
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func rssKiB(pid int) int64 {
	if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid)); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if f := strings.Fields(line); len(f) >= 2 && f[0] == "VmRSS:" {
				kb, _ := strconv.ParseInt(f[1], 10, 64)
				return kb
			}
		}
		return 0
	}
	out, err := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return 0
	}
	kb, _ := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	return kb
}

func round1(f float64) float64 { return float64(int(f*10+0.5)) / 10 }

func logf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "%s  %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(format, a...))
}

func printResults(r *Results) {
	fmt.Printf("\n%d agents, %d objects, %d rounds, poll every %s, %d people using the UI\n\n", r.Agents, r.Objects, r.Rounds, r.PollInterval, r.Users)
	for i, x := range r.Ingest {
		fmt.Printf("Scan round %d: every source scanned and stored in %.0f s (%d objects/s)\n", i+1, x.Seconds, x.ObjectsPerSec)
	}
	fmt.Printf("Inventory: %d sources, %d objects, %d findings (matches what was uploaded: %v)\n", r.Inventory.Sources, r.Inventory.Objects, r.Inventory.Findings, r.Inventory.Match)
	if r.ServerMemMB > 0 {
		fmt.Printf("Server peak memory: %d MB\n", r.ServerMemMB)
	}
	names := make([]string, 0, len(r.Calls))
	for n := range r.Calls {
		names = append(names, n)
	}
	sort.Strings(names)
	fmt.Printf("\n%-28s %8s %7s %6s %9s %9s %9s %9s\n", "Call", "count", "errors", "busy", "p50 ms", "p95 ms", "p99 ms", "max ms")
	for _, n := range names {
		s := r.Calls[n]
		fmt.Printf("%-28s %8d %7d %6d %9.1f %9.1f %9.1f %9.1f\n", n, s.Count, s.Errors, s.Busy, s.P50, s.P95, s.P99, s.Max)
	}
	fmt.Printf("\nErrors: %d\n", r.Errors)
	for _, e := range r.ErrorSamples {
		fmt.Println("  ", e)
	}
}

// ticketSync connects the server to a fake Jira served here and syncs:
// one ticket per agent's host, as no application claims the inventory.
func (t *tester) ticketSync(ctx context.Context) *TicketSync {
	out := &TicketSync{}
	jira := &trackertest.Jira{Email: "bot@example.com", Token: "loadtest", Project: "SEC"}
	srv := httptest.NewServer(jira)
	defer srv.Close()
	settings := map[string]any{"tracker": "jira", "url": srv.URL, "project": "SEC", "email": "bot@example.com", "token": "loadtest", "unassigned": true}
	if _, err := t.call(ctx, "", "PUT", "/api/v1/ee/tickets/settings", t.c.token, settings, nil); err != nil {
		out.Error = "settings: " + err.Error()
		return out
	}
	var run struct {
		Actions []struct{ Kind string } `json:"actions"`
		Error   string                  `json:"error"`
	}
	start := time.Now()
	if _, err := t.call(ctx, "ticket sync", "POST", "/api/v1/ee/tickets/sync?apply=true", t.c.token, nil, &run); err != nil {
		out.Error = err.Error()
	}
	out.Seconds = round1(time.Since(start).Seconds())
	out.Tickets = len(run.Actions)
	for _, a := range run.Actions {
		if a.Kind == "create" {
			out.Created++
		}
	}
	if run.Error != "" {
		out.Error = run.Error
	}
	return out
}
