// Package agent runs next to the data: it polls the Rewrap server for jobs,
// scans and migrates local folders or buckets with its own keys, and reports
// only metadata back.
//
// The agent is the security boundary. It only touches locations listed in
// its own configuration, and only migrates when allow_migrate is set
// locally, whatever the server asks.
//
// SPDX-License-Identifier: FSL-1.1-ALv2
package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/ProtonMail/go-crypto/openpgp"

	"github.com/miteshpant/rewrap"
	"github.com/miteshpant/rewrap/pkg/agex"
	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/cmsx"
	"github.com/miteshpant/rewrap/pkg/k8sscan"
	"github.com/miteshpant/rewrap/pkg/keyring"
	"github.com/miteshpant/rewrap/pkg/kms"
	"github.com/miteshpant/rewrap/pkg/migrate"
	"github.com/miteshpant/rewrap/pkg/netscan"
	"github.com/miteshpant/rewrap/pkg/pgp"
	"github.com/miteshpant/rewrap/pkg/policy"
	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/pkg/sources"
	"github.com/miteshpant/rewrap/pkg/store"
	"github.com/miteshpant/rewrap/pkg/winstore"
	"github.com/miteshpant/rewrap/server/api"
)

// Config is the agent's local configuration (JSON).
type Config struct {
	Server    string   `json:"server"`               // https://rewrap.example.com
	TokenEnv  string   `json:"token_env,omitempty"`  // default REWRAP_AGENT_TOKEN
	TokenFile string   `json:"token_file,omitempty"` // alternative to the env var
	Sources   []string `json:"sources"`              // the only locations this agent touches
	// SourceLists are local source list files (spec/SOURCES-v1.md), for
	// example from rewrap-finder assign: their sources are added to
	// Sources when the config is loaded. Like Sources, they are installed
	// on this machine, so the server still cannot widen what the agent
	// touches.
	SourceLists   []string `json:"source_lists,omitempty"`
	AllowMigrate  bool     `json:"allow_migrate,omitempty"` // permit migrate jobs
	Keyring       string   `json:"keyring,omitempty"`       // default ~/.rewrap/keyring.json
	KMSConfig     string   `json:"kms_config,omitempty"`
	PGPKey        string   `json:"pgp_key,omitempty"`               // current OpenPGP private key (passphrase: $REWRAP_PGP_PASSPHRASE)
	PGPKeys       []string `json:"pgp_keys,omitempty"`              // more private keys, e.g. the new post-quantum key used to verify upgrades
	PGPRecipients []string `json:"pgp_recipients,omitempty"`        // post-quantum public keys for openpgp policies
	KeepOriginal  bool     `json:"keep_original,omitempty"`         // openpgp/age policies: write upgraded copies next to originals
	AgeIdentities []string `json:"age_identities,omitempty"`        // age identity files (current and new)
	AgeRecipients []string `json:"age_recipients,omitempty"`        // post-quantum age recipients (age1pq1…) or files of them
	CMSKeys       []string `json:"cms_keys,omitempty"`              // cms policies: PEM private key files (current keys, and the new ML-KEM key)
	CMSRecipients []string `json:"cms_recipients,omitempty"`        // cms policies: ML-KEM public key or certificate files
	ZipPassword   string   `json:"zip_password_file,omitempty"`     // zip policies: file holding the archives' password
	ZipNewPass    string   `json:"zip_new_password_file,omitempty"` // zip policies: file holding a new password (optional)
	StateDir      string   `json:"state_dir,omitempty"`             // migration journals; default ~/.rewrap/agent
	PollInterval  string   `json:"poll_interval,omitempty"`
	SecrecyYears  int      `json:"secrecy_years,omitempty"` // default for scans
	Workers       int      `json:"workers,omitempty"`
	// AllowClassicalTargets permits migrations to policies that are not
	// post-quantum (for example legacy-x25519). Off by default, so a
	// compromised server cannot push a downgrade.
	AllowClassicalTargets bool `json:"allow_classical_targets,omitempty"`
	// InsecureHTTP allows a plain-HTTP server URL (the agent token would be
	// sent in cleartext). Loopback addresses are always allowed.
	InsecureHTTP bool `json:"insecure_http,omitempty"`
	// PathCheck also runs the post-quantum path test (rewrap pqcheck) on
	// each TLS endpoint this agent scans, from this machine's network: a
	// small classical handshake and a large post-quantum one. The verdict
	// goes on the finding. Off by default; the endpoints are still only
	// the tls:// sources listed here.
	PathCheck bool `json:"path_check,omitempty"`
	// AgentWatch reports the AI agents on this machine (off by default).
	AgentWatch *AgentWatchConfig `json:"agentwatch,omitempty"`
}

// LoadConfig reads a JSON config file.
func LoadConfig(path string) (Config, error) {
	var c Config
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("agent config %s: %w", path, err)
	}
	for _, lp := range c.SourceLists {
		if !filepath.IsAbs(lp) {
			lp = filepath.Join(filepath.Dir(path), lp)
		}
		locs, err := sourceListLocations(lp)
		if err != nil {
			return c, fmt.Errorf("agent config %s: source list %s: %w", path, lp, err)
		}
		for _, l := range locs {
			if !slices.Contains(c.Sources, l) {
				c.Sources = append(c.Sources, l)
			}
		}
	}
	return c, nil
}

// sourceListLocations reads a source list and returns the locations to add
// to Sources, with database passwords resolved from their credential
// references on this machine.
func sourceListLocations(path string) ([]string, error) {
	l, err := sources.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, s := range l.Sources {
		if !slices.Contains(sources.AgentTypes, s.Type) {
			return nil, fmt.Errorf("%s source %s: an agent scans %s sources only (rewrap-finder assign leaves the others out)", s.Type, s.Location, strings.Join(sources.AgentTypes, ", "))
		}
		loc, _, err := sources.Open(s)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s.Location, err)
		}
		if s.Type == sources.TypeTLS && !strings.Contains(loc, "://") {
			loc = "tls://" + loc
		}
		out = append(out, loc)
	}
	return out, nil
}

// Agent executes jobs.
type Agent struct {
	cfg      Config
	token    string
	version  string
	interval time.Duration
	http     *http.Client
	Log      *slog.Logger

	watchState *watchState
}

// New validates the configuration.
func New(cfg Config, version string) (*Agent, error) {
	tok, err := loadToken(cfg)
	if err != nil {
		if verr := validate(cfg); verr != nil {
			return nil, verr
		}
		return nil, err
	}
	return newWithToken(cfg, tok, version)
}

func validate(cfg Config) error {
	if cfg.Server == "" {
		return errors.New("agent: server is required")
	}
	if len(cfg.Sources) == 0 {
		return errors.New("agent: at least one source is required")
	}
	if u, err := url.Parse(cfg.Server); err != nil || (u.Scheme != "https" && !(u.Scheme == "http" && (cfg.InsecureHTTP || loopback(u.Hostname())))) {
		return fmt.Errorf("agent: server %q must use https (the agent token is sent with every request); set insecure_http only for testing", cfg.Server)
	}
	return nil
}

// newWithToken finishes New with a token already loaded.
func newWithToken(cfg Config, tok, version string) (*Agent, error) {
	if err := validate(cfg); err != nil {
		return nil, err
	}
	var err error
	if cfg.Keyring == "" {
		cfg.Keyring = keyring.DefaultPath()
	}
	if cfg.StateDir == "" {
		home, _ := os.UserHomeDir()
		cfg.StateDir = filepath.Join(home, ".rewrap", "agent")
	}
	if cfg.SecrecyYears == 0 {
		cfg.SecrecyYears = 10
	}
	interval := 15 * time.Second
	if cfg.PollInterval != "" {
		if interval, err = time.ParseDuration(cfg.PollInterval); err != nil {
			return nil, fmt.Errorf("agent: poll_interval: %w", err)
		}
	}
	ws, err := parseWatch(cfg.AgentWatch)
	if err != nil {
		return nil, err
	}
	return &Agent{cfg: cfg, token: tok, version: version, interval: interval, watchState: ws,
		http: &http.Client{Timeout: 5 * time.Minute}, Log: slog.New(slog.DiscardHandler)}, nil
}

func loadToken(cfg Config) (string, error) {
	if cfg.TokenFile != "" {
		b, err := os.ReadFile(cfg.TokenFile)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	env := cfg.TokenEnv
	if env == "" {
		env = "REWRAP_AGENT_TOKEN"
	}
	if t := os.Getenv(env); t != "" {
		return t, nil
	}
	return "", fmt.Errorf("agent: no token (set %s or token_file)", env)
}

// Run polls until ctx is cancelled.
func (a *Agent) Run(ctx context.Context) error {
	for {
		handled, err := a.RunOnce(ctx)
		if err != nil {
			a.Log.Warn("poll failed", "err", err)
		}
		if handled {
			continue // look for the next job right away
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(a.interval):
		}
	}
}

// RunOnce sends a heartbeat and executes at most one job.
func (a *Agent) RunOnce(ctx context.Context) (bool, error) {
	host, _ := os.Hostname()
	if err := a.call(ctx, "POST", "/api/v1/agent/heartbeat", api.Heartbeat{
		Version: a.version, Hostname: host, Sources: a.reportedSources(), CanMigrate: a.cfg.AllowMigrate,
	}, nil); err != nil {
		return false, err
	}
	if err := a.watch(ctx, time.Now()); err != nil {
		a.Log.Warn("agentwatch failed", "err", err)
	}
	var job api.Job
	if err := a.call(ctx, "POST", "/api/v1/agent/jobs/claim", nil, &job); err != nil {
		return false, err
	}
	if job.ID == "" {
		return false, nil
	}
	a.Log.Info("job", "id", job.ID, "kind", job.Kind, "location", job.Location)
	jobCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := a.keepAlive(jobCtx, job.ID, cancel)
	c := a.execute(jobCtx, job)
	if jobCtx.Err() != nil && ctx.Err() == nil && c.Status != api.StatusDone {
		c.Error = "cancelled by an operator: " + c.Error
	}
	if c.Status == api.StatusFailed {
		a.Log.Warn("job failed", "id", job.ID, "err", c.Error)
	}
	// Heartbeats go on while the result is uploaded, so the job's lease
	// holds if the server asks the agent to wait its turn.
	err := a.complete(ctx, job.ID, capCompletion(c))
	stop()
	return true, err
}

// Upload caps: a scan lists at most MaxUploadFindings findings (highest
// risk first; all are still counted) and a migration report at most
// MaxUploadItems items (failures first), so huge sources can be reported.
var (
	MaxUploadFindings = 100_000
	MaxUploadItems    = 50_000
)

func capCompletion(c api.Completion) api.Completion {
	if c.Scan != nil && len(c.Scan.Findings) > MaxUploadFindings {
		// Findings are sorted by risk, highest first; the summary keeps the
		// full counts and the server marks the evidence partial.
		c.Scan.Findings = c.Scan.Findings[:MaxUploadFindings]
	}
	if c.Migration != nil && len(c.Migration.Items) > MaxUploadItems {
		c.Migration.Items = c.Migration.Items[:MaxUploadItems] // failures sort first
	}
	return c
}

// keepAlive sends heartbeats while a job runs, which keeps the agent online
// and renews the job's lease, and cancels the job when an operator asks.
func (a *Agent) keepAlive(ctx context.Context, jobID string, cancel context.CancelFunc) (stop func()) {
	done := make(chan struct{})
	every := min(a.interval, 30*time.Second)
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case <-t.C:
				var resp api.HeartbeatResponse
				host, _ := os.Hostname()
				if err := a.call(ctx, "POST", "/api/v1/agent/heartbeat", api.Heartbeat{Version: a.version, Hostname: host,
					Sources: a.reportedSources(), CanMigrate: a.cfg.AllowMigrate, Running: []string{jobID}}, &resp); err != nil {
					continue
				}
				for _, id := range resp.Cancel {
					if id == jobID {
						a.Log.Warn("job cancelled by an operator", "id", jobID)
						cancel()
					}
				}
			}
		}
	}()
	return func() { close(done) }
}

// complete reports a job's outcome. It uses its own context with retries,
// so a shutdown (cancelled run context) does not lose the result, and the
// job does not hang in "running".
func (a *Agent) complete(ctx context.Context, jobID string, c api.Completion) error {
	var err error
	busy := 0
	for attempt := 0; attempt < 5; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(1<<attempt) * 200 * time.Millisecond)
		}
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
		err = a.call(cctx, "POST", "/api/v1/agent/jobs/"+jobID+"/complete", c, nil)
		cancel()
		if err == nil || strings.Contains(err.Error(), "409") || strings.Contains(err.Error(), "404") {
			return err
		}
		// A busy server asks for a retry: wait and do not count it as a
		// failure, for up to an hour.
		if strings.Contains(err.Error(), "HTTP 503") && busy < 120 {
			busy++
			attempt--
			time.Sleep(time.Duration(10+rand.IntN(20)) * time.Second)
		}
	}
	return err
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// resolve maps a job location to the location to open, or "" when the
// location is outside this agent's sources. The server may be compromised,
// so the check is strict:
//   - database sources must match exactly (the configured URL or its
//     redacted form); query parameters could otherwise redirect the
//     connection, and its password, to another host;
//   - filesystem paths are compared after resolving symlinks, so a link
//     inside a source cannot reach outside it; the resolved path is opened;
//   - other locations (s3://, tls://, ssh://) by prefix, as before.
func (a *Agent) resolve(loc string) string {
	for _, s := range a.cfg.Sources {
		switch {
		case store.IsDatabase(s):
			if loc == s || loc == store.Redact(s) {
				return s
			}
		case strings.Contains(s, "://") || strings.Contains(loc, "://"):
			if prefixWithin(loc, s) {
				return loc
			}
		default:
			if real := realWithin(loc, s); real != "" {
				return real
			}
		}
	}
	return ""
}

func prefixWithin(loc, source string) bool {
	base := strings.TrimRight(source, "/")
	if loc == source || loc == base {
		return true
	}
	return strings.HasPrefix(loc, base+"/") && !strings.Contains(loc[len(base):], "/../") && !strings.HasSuffix(loc, "/..")
}

// realWithin returns the symlink-free path of loc if it lies inside source
// (also resolved), or "".
func realWithin(loc, source string) string {
	rl, err := filepath.EvalSymlinks(loc)
	if err != nil {
		return ""
	}
	rs, err := filepath.EvalSymlinks(source)
	if err != nil {
		return ""
	}
	rl, _ = filepath.Abs(rl)
	rs, _ = filepath.Abs(rs)
	rel, err := filepath.Rel(rs, rl)
	if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
		return ""
	}
	return rl
}

// reportedSources are the sources sent to the server: credentials removed.
func (a *Agent) reportedSources() []string {
	out := make([]string, len(a.cfg.Sources))
	for i, s := range a.cfg.Sources {
		out[i] = store.Redact(s)
	}
	return out
}

// firstLine reads a password file's first line; "" reads nothing.
func firstLine(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	line, _, _ := strings.Cut(string(b), "\n")
	return []byte(strings.TrimSuffix(line, "\r")), nil
}

func failed(format string, args ...any) api.Completion {
	return api.Completion{Status: api.StatusFailed, Error: fmt.Sprintf(format, args...)}
}

func (a *Agent) execute(ctx context.Context, job api.Job) api.Completion {
	loc := a.resolve(job.Location)
	if loc == "" {
		return failed("location %q is not in this agent's sources", job.Location)
	}
	if job.Kind == api.JobMigrate && !a.cfg.AllowMigrate {
		return failed("migrations are disabled on this agent (allow_migrate is false)")
	}
	if strings.HasPrefix(job.Location, "k8s://") {
		// A Kubernetes cluster: k8s://in-cluster (this pod's service account)
		// or k8s://CONTEXT (kubectl's kubeconfig on this machine).
		if job.Kind != api.JobScan {
			return failed("Kubernetes clusters can only be scanned")
		}
		ps, err := a.policies(ctx)
		if err != nil {
			return failed("policies: %v", err)
		}
		name := strings.TrimPrefix(job.Location, "k8s://")
		if name == "" || strings.Contains(name, "/") {
			return failed("a Kubernetes source is a whole cluster: k8s://in-cluster or k8s://CONTEXT")
		}
		var cfg *k8sscan.Config
		if name == k8sscan.InCluster {
			cfg, err = k8sscan.LoadInCluster()
		} else {
			cfg, err = k8sscan.LoadKubectl(ctx, "", name)
		}
		if err != nil {
			return failed("%v", err)
		}
		years := job.SecrecyYears
		if years == 0 {
			years = a.cfg.SecrecyYears
		}
		res := k8sscan.Scan(ctx, cfg, k8sscan.Options{Options: scan.Options{SecrecyYears: years, Policies: ps}})
		if res.Summary.Errors > 0 && res.Summary.Findings == 0 {
			return failed("%s", strings.Join(res.ErrorList, "; "))
		}
		return api.Completion{Status: api.StatusDone, Scan: res}
	}
	if strings.HasPrefix(job.Location, "winstore://") || strings.HasPrefix(job.Location, "adcs://") {
		// Windows certificate stores (winstore:// for the default stores,
		// winstore://LocalMachine/My for one) or the forest's AD CS
		// templates (adcs://ad). Read-only.
		if job.Kind != api.JobScan {
			return failed("certificate stores and templates can only be scanned")
		}
		years := job.SecrecyYears
		if years == 0 {
			years = a.cfg.SecrecyYears
		}
		var entries []winstore.Entry
		var ts []winstore.Template
		var errs []string
		if rest, ok := strings.CutPrefix(job.Location, "winstore://"); ok {
			stores := winstore.DefaultStores
			if rest != "" {
				stores = []string{rest}
			}
			for _, st := range stores {
				es, err := winstore.ReadStore(st)
				if err != nil {
					if errors.Is(err, winstore.ErrNotWindows) {
						return failed("%v", err)
					}
					errs = append(errs, err.Error())
				}
				entries = append(entries, es...)
			}
		} else {
			if job.Location != "adcs://ad" {
				return failed("an AD CS source is adcs://ad: the templates of this machine's forest")
			}
			got, err := winstore.ReadAD(ctx)
			if err != nil {
				return failed("%v", err)
			}
			ts = got
		}
		host, _ := os.Hostname()
		res := winstore.Combined(host, job.Location, entries, ts, errs, scan.Options{SecrecyYears: years})
		if res.Summary.Errors > 0 && res.Summary.Findings == 0 {
			return failed("%s", strings.Join(res.ErrorList, "; "))
		}
		return api.Completion{Status: api.StatusDone, Scan: res}
	}
	if strings.HasPrefix(job.Location, "traffic://") {
		// Network sensor or firewall logs on this machine, read in place:
		// traffic:///opt/zeek/logs/current. Passive: nothing is contacted.
		if job.Kind != api.JobScan {
			return failed("traffic logs can only be scanned")
		}
		dir := strings.TrimPrefix(loc, "traffic://")
		inside := ""
		for _, s := range a.cfg.Sources {
			if src, ok := strings.CutPrefix(s, "traffic://"); ok {
				if inside = realWithin(dir, src); inside != "" {
					break
				}
			}
		}
		if inside == "" || !filepath.IsAbs(dir) {
			return failed("traffic logs must be an absolute path inside a traffic:// source")
		}
		years := job.SecrecyYears
		if years == 0 {
			years = a.cfg.SecrecyYears
		}
		ps, err := a.policies(ctx)
		if err != nil {
			return failed("policies: %v", err)
		}
		res, err := netscan.ImportLogs([]string{inside}, scan.Options{SecrecyYears: years, Policies: ps})
		if err != nil {
			return failed("%v", err)
		}
		return api.Completion{Status: api.StatusDone, Scan: res}
	}
	if netscan.IsTarget(job.Location) {
		if job.Kind != api.JobScan {
			return failed("network endpoints can only be scanned")
		}
		ps, err := a.policies(ctx)
		if err != nil {
			return failed("policies: %v", err)
		}
		years := job.SecrecyYears
		if years == 0 {
			years = a.cfg.SecrecyYears
		}
		res := netscan.Scan(ctx, []string{job.Location}, scan.Options{SecrecyYears: years, Policies: ps}, 1)
		if res.Summary.Errors > 0 && res.Summary.Findings == 0 {
			return failed("%s", strings.Join(res.ErrorList, "; "))
		}
		if a.cfg.PathCheck {
			a.pathCheck(ctx, job.Location, res)
		}
		return api.Completion{Status: api.StatusDone, Scan: res}
	}
	st, err := store.Open(ctx, loc)
	if err != nil {
		return failed("%v", err)
	}
	ps, err := a.policies(ctx)
	if err != nil {
		return failed("policies: %v", err)
	}
	switch job.Kind {
	case api.JobScan:
		res, err := a.scan(ctx, st, job, ps)
		if err != nil {
			return failed("scan: %v", err)
		}
		a.watchState.noteScan(job.Location, res)
		return api.Completion{Status: api.StatusDone, Scan: res}
	case api.JobPlan, api.JobMigrate:
		if job.Kind == api.JobMigrate && !a.cfg.AllowClassicalTargets {
			name := job.Policy
			if name == "" {
				name = ps.Default
			}
			if p, ok := ps.Get(name); ok && !p.PostQuantum() {
				return failed("refusing to migrate to policy %q: it is not post-quantum (deprecated or classical recipients); set allow_classical_targets in the agent config to permit it", name)
			}
		}
		client, keys, err := a.client(ps)
		if err != nil {
			return failed("%v", err)
		}
		var recipients openpgp.EntityList
		for _, p := range a.cfg.PGPRecipients {
			el, err := pgp.ReadKeyRingFile(p, "")
			if err != nil {
				return failed("%v", err)
			}
			recipients = append(recipients, el...)
		}
		var ageIDs []age.Identity
		for _, p := range a.cfg.AgeIdentities {
			ids, err := agex.ParseIdentitiesFile(p)
			if err != nil {
				return failed("%v", err)
			}
			ageIDs = append(ageIDs, ids...)
		}
		var ageRcpts []age.Recipient
		for _, s := range a.cfg.AgeRecipients {
			rs, err := agex.ParseRecipient(s)
			if err != nil {
				return failed("%v", err)
			}
			ageRcpts = append(ageRcpts, rs...)
		}
		var cmsKeys []any
		for _, p := range a.cfg.CMSKeys {
			b, err := os.ReadFile(p)
			if err != nil {
				return failed("%v", err)
			}
			ks, err := cmsx.ParsePrivateKeys(b)
			if err != nil {
				return failed("%s: %v", p, err)
			}
			cmsKeys = append(cmsKeys, ks...)
		}
		var cmsRcpts []cmsx.Recipient
		for _, p := range a.cfg.CMSRecipients {
			b, err := os.ReadFile(p)
			if err != nil {
				return failed("%v", err)
			}
			rs, err := cmsx.ParseRecipients(b)
			if err != nil {
				return failed("%s: %v", p, err)
			}
			cmsRcpts = append(cmsRcpts, rs...)
		}
		zipPass, err := firstLine(a.cfg.ZipPassword)
		if err != nil {
			return failed("zip_password_file: %v", err)
		}
		zipNew, err := firstLine(a.cfg.ZipNewPass)
		if err != nil {
			return failed("zip_new_password_file: %v", err)
		}
		opts := migrate.Options{CMSKeys: cmsKeys, CMSRecipients: cmsRcpts, ZipPassword: zipPass, ZipNewPassword: zipNew,
			AgeIdentities: ageIDs, AgeRecipients: ageRcpts, Target: job.Policy, DryRun: job.Kind == api.JobPlan, PGPKeys: keys, PGPRecipients: recipients, KeepOriginal: a.cfg.KeepOriginal, Workers: a.cfg.Workers, HeaderOnly: job.HeaderOnly}
		if job.Kind == api.JobMigrate {
			if err := os.MkdirAll(a.cfg.StateDir, 0o700); err != nil {
				return failed("%v", err)
			}
			h := sha256.Sum256([]byte(job.Location + "\x00" + job.Policy))
			opts.Journal = filepath.Join(a.cfg.StateDir, "journal-"+hex.EncodeToString(h[:8])+".jsonl")
		}
		rep, err := migrate.Run(ctx, st, client, opts)
		if err != nil {
			return failed("%s: %v", job.Kind, err)
		}
		c := api.Completion{Status: api.StatusDone, Migration: rep}
		if rep.Counts[migrate.StatusFailed] > 0 {
			c.Status, c.Error = api.StatusFailed, fmt.Sprintf("%d objects failed (originals untouched)", rep.Counts[migrate.StatusFailed])
		}
		if job.Kind == api.JobMigrate {
			// Rescan so the server's inventory reflects the upgrade.
			if res, err := a.scan(ctx, st, job, ps); err == nil {
				c.Scan = res
			}
		}
		return c
	}
	return failed("unknown job kind %q", job.Kind)
}

func (a *Agent) scan(ctx context.Context, st store.Store, job api.Job, ps *policy.Set) (*scan.Result, error) {
	years := job.SecrecyYears
	if years == 0 {
		years = a.cfg.SecrecyYears
	}
	target := job.Policy
	if target == "" {
		target = ps.Default
	}
	opts := scan.Options{SecrecyYears: years, Policies: ps, Target: target}
	res, err := scan.Run(ctx, st, scan.RunOptions{Options: opts, Workers: a.cfg.Workers})
	if res != nil && err == nil && store.IsDatabase(job.Location) {
		netscan.AddDatabaseTLS(ctx, res, job.Location, opts) // host and port only: no credentials needed
	}
	if res != nil {
		res.Host, _ = os.Hostname()
	}
	return res, err
}

func (a *Agent) policies(ctx context.Context) (*policy.Set, error) {
	var raw json.RawMessage
	if err := a.call(ctx, "GET", "/api/v1/agent/policies", nil, &raw); err != nil {
		return nil, err
	}
	return policy.Parse(raw)
}

func (a *Agent) client(ps *policy.Set) (*rewrap.Client, openpgp.EntityList, error) {
	kr, err := keyring.Open(a.cfg.Keyring)
	if err != nil {
		return nil, nil, err
	}
	c := rewrap.New(kr, ps)
	if a.cfg.KMSConfig != "" {
		provs, err := kms.LoadConfig(a.cfg.KMSConfig)
		if err != nil {
			return nil, nil, err
		}
		kms.Register(c, provs)
	}
	pass := os.Getenv("REWRAP_PGP_PASSPHRASE")
	var keys openpgp.EntityList
	for _, p := range append([]string{a.cfg.PGPKey}, a.cfg.PGPKeys...) {
		if p == "" {
			continue
		}
		el, err := pgp.ReadKeyRingFile(p, pass)
		if err != nil {
			return nil, nil, err
		}
		keys = append(keys, el...)
	}
	return c, keys, nil
}

// call performs an authenticated JSON request. A 204 leaves out untouched.
func (a *Agent) call(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(a.cfg.Server, "/")+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("%s %s: HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

// pathCheck runs rewrap pqcheck on a TLS endpoint from this machine and
// records the verdict on the endpoint's findings: whether the network path
// from here carries the larger post-quantum handshake. A broken path makes
// the finding at least high, since enabling post-quantum key exchange for
// clients here would break their connections.
func (a *Agent) pathCheck(ctx context.Context, loc string, res *scan.Result) {
	t, err := netscan.ParseTarget(loc)
	if err != nil || t.Scheme != "tls" {
		return
	}
	r := netscan.Compat(ctx, t)
	host, _ := os.Hostname()
	for i := range res.Findings {
		f := &res.Findings[i]
		if f.Labels == nil {
			f.Labels = map[string]string{}
		}
		f.Labels["path_check"] = r.Verdict
		f.Labels["path_check_from"] = host
		if r.Verdict == netscan.CompatBroken {
			f.SetMinRisk(algo.RiskHigh)
			f.Advice = strings.TrimSpace(f.Advice + " From " + host + " the network path drops the larger post-quantum handshake: " + r.Summary)
		}
	}
}
