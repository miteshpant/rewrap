// SPDX-License-Identifier: FSL-1.1-ALv2

// Package stack runs the control plane on one machine with Docker Compose:
// PostgreSQL, the server and one agent. It backs `rewrap up`.
//
// Prepare writes a project directory (compose.yml, .env with generated
// secrets, the agent's configuration and the audit key) and keeps any
// secrets already there, so running it again never locks you out of an
// existing installation. Up starts the services, registers the agent, and
// runs a first scan through the server, which proves the whole path works.
package stack

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/demo"
	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/server/api"
)

//go:embed compose.yml
var composeFile []byte

// AgentName is the name the local agent is registered under.
const AgentName = "local"

// AgentSource is where the scanned folder appears inside the agent container.
const AgentSource = "/data"

// DefaultImage is the container image for a release version (v0.4.0 →
// ghcr.io/miteshpant/rewrap:0.4.0); development builds use :latest, which
// tracks the main branch.
func DefaultImage(version string) string {
	v := strings.TrimPrefix(version, "v")
	if v == "" || strings.Contains(v, "dev") || strings.Count(v, ".") != 2 {
		return "ghcr.io/miteshpant/rewrap:latest"
	}
	return "ghcr.io/miteshpant/rewrap:" + v
}

// Options configure Prepare. Zero values keep what an existing project
// directory already has, or use the defaults.
type Options struct {
	Dir     string // project directory
	Image   string // container image
	Port    int    // web UI port on 127.0.0.1 (default 8080)
	ScanDir string // folder the agent scans (default: generated demo data)
}

// ImageNote says, when an existing installation runs another image than this
// release's, how to move it to this release; "" when they match or this is a
// development build. The installation is never upgraded without being asked.
func ImageNote(installed, version string) string {
	want := DefaultImage(version)
	if installed == want || strings.HasSuffix(want, ":latest") {
		return ""
	}
	return fmt.Sprintf("Note: this installation runs %s, not %s like this rewrap.\n"+
		"      To upgrade it: rewrap up --image %s", installed, want, want)
}

// Image is the container image an existing installation in dir uses, or "".
func Image(dir string) string {
	env, err := readEnv(filepath.Join(dir, ".env"))
	if err != nil {
		return ""
	}
	return env["REWRAP_IMAGE"]
}

// Settings describe a prepared project directory.
type Settings struct {
	Dir        string
	Image      string
	Port       int
	ScanDir    string
	AdminToken string
	Demo       bool // ScanDir holds generated demo data
}

// URL is the web UI address.
func (s *Settings) URL() string { return fmt.Sprintf("http://127.0.0.1:%d", s.Port) }

// TokenFile holds the agent's token once the agent is registered.
func (s *Settings) TokenFile() string { return filepath.Join(s.Dir, "config", "agent-token") }

// Prepare creates or updates the project directory.
func Prepare(o Options) (*Settings, error) {
	dir, err := filepath.Abs(o.Dir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	envPath := filepath.Join(dir, ".env")
	env, err := readEnv(envPath)
	if err != nil {
		return nil, err
	}
	keep := func(key, value string) {
		if value != "" {
			env[key] = value
		}
	}
	if env["COMPOSE_PROJECT_NAME"] == "" {
		// One installation per directory: its containers and database volume
		// are named after it, so two directories never share a database.
		env["COMPOSE_PROJECT_NAME"] = projectName(dir)
	}
	if env["REWRAP_ADMIN_TOKEN"] == "" {
		env["REWRAP_ADMIN_TOKEN"] = randomHex(32)
	}
	if env["REWRAP_DB_PASSWORD"] == "" {
		env["REWRAP_DB_PASSWORD"] = randomHex(24)
	}
	keep("REWRAP_IMAGE", o.Image)
	if env["REWRAP_IMAGE"] == "" {
		return nil, errors.New("stack: no container image")
	}
	if o.Port != 0 {
		if o.Port < 1 || o.Port > 65535 {
			return nil, fmt.Errorf("stack: port %d is out of range", o.Port)
		}
		env["REWRAP_PORT"] = strconv.Itoa(o.Port)
	}
	if env["REWRAP_PORT"] == "" {
		env["REWRAP_PORT"] = "8080"
	}
	port, err := strconv.Atoi(env["REWRAP_PORT"])
	if err != nil {
		return nil, fmt.Errorf("stack: REWRAP_PORT in %s: %w", envPath, err)
	}

	s := &Settings{Dir: dir, Image: env["REWRAP_IMAGE"], Port: port, AdminToken: env["REWRAP_ADMIN_TOKEN"]}
	demoData := filepath.Join(dir, "demo", "data")
	switch {
	case o.ScanDir != "":
		abs, err := filepath.Abs(o.ScanDir)
		if err != nil {
			return nil, err
		}
		if fi, err := os.Stat(abs); err != nil || !fi.IsDir() {
			return nil, fmt.Errorf("stack: %s is not a folder", o.ScanDir)
		}
		env["REWRAP_SCAN_DIR"] = abs
	case env["REWRAP_SCAN_DIR"] == "":
		if _, err := os.Stat(demoData); err != nil {
			if _, err := demo.Generate(filepath.Join(dir, "demo")); err != nil {
				return nil, fmt.Errorf("stack: demo data: %w", err)
			}
		}
		env["REWRAP_SCAN_DIR"] = demoData
	}
	s.ScanDir = env["REWRAP_SCAN_DIR"]
	s.Demo = s.ScanDir == demoData

	// Containers run as the invoking user, so they can read the 0600 files
	// written here and write the agent's state. Windows has no such ids;
	// the image's nonroot user is used there.
	if runtime.GOOS != "windows" {
		env["REWRAP_UID"] = strconv.Itoa(os.Getuid())
		env["REWRAP_GID"] = strconv.Itoa(os.Getgid())
	}

	if err := writeEnv(envPath, env); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, "compose.yml"), composeFile, 0o644); err != nil {
		return nil, err
	}
	cfgDir := filepath.Join(dir, "config")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(dir, "agent-state"), 0o700); err != nil {
		return nil, err
	}
	auditKey := filepath.Join(cfgDir, "audit-key")
	if _, err := os.Stat(auditKey); errors.Is(err, os.ErrNotExist) {
		// The key that seals the audit log's head lives outside PostgreSQL,
		// as the server requires. Losing it makes the log unverifiable.
		if err := os.WriteFile(auditKey, []byte(randomHex(32)+"\n"), 0o600); err != nil {
			return nil, err
		}
	}
	serverCfg := filepath.Join(cfgDir, "server.json")
	if _, err := os.Stat(serverCfg); errors.Is(err, os.ErrNotExist) {
		// The server's team settings (REWRAP_EE_CONFIG). Written once and
		// then left to the administrator: tickets, single sign-on, audit
		// forwarding. Empty means the defaults.
		if err := os.WriteFile(serverCfg, []byte("{}\n"), 0o600); err != nil {
			return nil, err
		}
	}
	agentCfg, _ := json.MarshalIndent(map[string]any{
		"server":        "http://server:8080",
		"insecure_http": true, // private Compose network; see compose.yml
		"token_file":    "/config/agent-token",
		"sources":       []string{AgentSource},
		"state_dir":     "/state",
		"keyring":       "/state/keyring.json",
		"poll_interval": "5s",
	}, "", "  ")
	if err := os.WriteFile(filepath.Join(cfgDir, "agent.json"), append(agentCfg, '\n'), 0o600); err != nil {
		return nil, err
	}
	return s, nil
}

// DefaultDir is where `rewrap up` keeps its installation.
func DefaultDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "rewrap-stack"
	}
	return filepath.Join(home, ".rewrap", "stack")
}

// projectName is "rewrap" for the default directory, else "rewrap-" and the
// directory's name in the characters Compose accepts.
func projectName(dir string) string {
	if def, err := filepath.Abs(DefaultDir()); err == nil && def == dir {
		return "rewrap"
	}
	var b strings.Builder
	for _, r := range strings.ToLower(filepath.Base(dir)) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	name := strings.Trim(b.String(), "-_")
	if name == "" || name == "rewrap" {
		return "rewrap-stack"
	}
	return "rewrap-" + name
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// readEnv reads KEY=VALUE lines; a missing file is an empty map.
func readEnv(path string) (map[string]string, error) {
	env := map[string]string{}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return env, nil
	} else if err != nil {
		return nil, err
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("stack: %s: bad line %q", path, line)
		}
		env[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
	}
	return env, sc.Err()
}

func writeEnv(path string, env map[string]string) error {
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("# Rewrap control plane settings, read by docker compose. Keep this file\n# private: it holds the admin token and the database password.\n")
	for _, k := range keys {
		if strings.ContainsAny(env[k], "\n\"") {
			return fmt.Errorf("stack: %s cannot hold a newline or a quote", k)
		}
		fmt.Fprintf(&b, "%s=\"%s\"\n", k, env[k])
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		return err
	}
	return os.Chmod(path, 0o600) // also tighten a file that already existed
}

// Runner runs docker compose in a project directory.
type Runner interface {
	Compose(ctx context.Context, dir string, args ...string) error
}

// Docker runs the docker CLI.
type Docker struct{ Stdout, Stderr io.Writer }

// Check reports whether docker compose is available.
func (d Docker) Check(ctx context.Context) error {
	if err := exec.CommandContext(ctx, "docker", "compose", "version").Run(); err != nil {
		return errors.New("Docker with the compose plugin is required: install Docker Desktop or Docker Engine (https://docs.docker.com/get-docker/), start it, and try again")
	}
	return nil
}

// Compose runs `docker compose` with the given arguments.
func (d Docker) Compose(ctx context.Context, dir string, args ...string) error {
	cmd := exec.CommandContext(ctx, "docker", append([]string{"compose", "--project-directory", dir}, args...)...)
	cmd.Stdout, cmd.Stderr = d.Stdout, d.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("docker compose %s: %w", strings.Join(args, " "), err)
	}
	return nil
}

// Client talks to the server's API with the admin token.
type Client struct {
	Base  string
	Token string
	HTTP  *http.Client
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) (int, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if resp.StatusCode >= 300 {
		var e struct{ Error string }
		json.Unmarshal(b, &e)
		if e.Error == "" {
			e.Error = strings.TrimSpace(string(b))
		}
		return resp.StatusCode, fmt.Errorf("%s %s: %d %s", method, path, resp.StatusCode, e.Error)
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			return resp.StatusCode, fmt.Errorf("%s %s: %w", method, path, err)
		}
	}
	return resp.StatusCode, nil
}

// poll calls f every interval until it returns true or an error, or the
// timeout passes.
func poll(ctx context.Context, timeout, interval time.Duration, what string, f func() (bool, error)) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var last error
	for {
		ok, err := f()
		if ok {
			return nil
		}
		if err != nil {
			last = err
		}
		select {
		case <-ctx.Done():
			if last != nil {
				return fmt.Errorf("%s: timed out after %s: %w", what, timeout, last)
			}
			return fmt.Errorf("%s: timed out after %s", what, timeout)
		case <-time.After(interval):
		}
	}
}

// WaitHealthy waits for /healthz to answer 200.
func (c *Client) WaitHealthy(ctx context.Context, timeout time.Duration) error {
	return poll(ctx, timeout, time.Second, "waiting for the server", func() (bool, error) {
		_, err := c.do(ctx, "GET", "/healthz", nil, nil)
		return err == nil, err
	})
}

// EnsureAgent registers the local agent and writes its token, unless the
// token file already exists. An agent of that name whose token was lost is
// replaced.
func (c *Client) EnsureAgent(ctx context.Context, name, tokenFile string) error {
	if b, err := os.ReadFile(tokenFile); err == nil {
		// A saved token is kept only while the server still accepts it: after
		// the database was deleted (down -v) or the agent removed, the agent
		// would otherwise start with a token the server rejects and never
		// come online.
		ok, err := c.agentTokenValid(ctx, strings.TrimSpace(string(b)))
		if err != nil {
			return fmt.Errorf("checking the saved agent token: %w", err)
		}
		if ok {
			return nil
		}
	}
	var created api.AgentCreated
	code, err := c.do(ctx, "POST", "/api/v1/agents", map[string]string{"name": name}, &created)
	if code == http.StatusConflict {
		var agents []api.Agent
		if _, err := c.do(ctx, "GET", "/api/v1/agents", nil, &agents); err != nil {
			return err
		}
		for _, a := range agents {
			if a.Name == name {
				if _, err := c.do(ctx, "DELETE", "/api/v1/agents/"+a.ID, nil, nil); err != nil {
					return err
				}
			}
		}
		_, err = c.do(ctx, "POST", "/api/v1/agents", map[string]string{"name": name}, &created)
	}
	if err != nil {
		return fmt.Errorf("registering the agent: %w", err)
	}
	return os.WriteFile(tokenFile, []byte(created.Token+"\n"), 0o600)
}

// agentTokenValid asks the server whether it accepts an agent token, with a
// read-only agent request.
func (c *Client) agentTokenValid(ctx context.Context, token string) (bool, error) {
	if token == "" {
		return false, nil
	}
	ac := &Client{Base: c.Base, Token: token, HTTP: c.HTTP}
	code, err := ac.do(ctx, "GET", "/api/v1/agent/policies", nil, nil)
	switch {
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return false, nil
	case err != nil:
		return false, err
	}
	return true, nil
}

// WaitAgent waits until the named agent is online and reports source.
func (c *Client) WaitAgent(ctx context.Context, name, source string, timeout time.Duration) (api.Agent, error) {
	var found api.Agent
	err := poll(ctx, timeout, time.Second, "waiting for the agent to connect", func() (bool, error) {
		var agents []api.Agent
		if _, err := c.do(ctx, "GET", "/api/v1/agents", nil, &agents); err != nil {
			return false, err
		}
		for _, a := range agents {
			if a.Name == name && a.Online {
				for _, s := range a.Sources {
					if s == source {
						found = a
						return true, nil
					}
				}
			}
		}
		return false, nil
	})
	return found, err
}

// Scan runs a scan job through the server and returns its stored result.
func (c *Client) Scan(ctx context.Context, agentID, location string, timeout time.Duration) (*api.Job, *scan.Result, error) {
	var job api.Job
	if _, err := c.do(ctx, "POST", "/api/v1/jobs", api.JobRequest{Kind: api.JobScan, AgentID: agentID, Location: location}, &job); err != nil {
		return nil, nil, err
	}
	err := poll(ctx, timeout, time.Second, "waiting for the scan", func() (bool, error) {
		var jobs []api.Job
		if _, err := c.do(ctx, "GET", "/api/v1/jobs", nil, &jobs); err != nil {
			return false, err
		}
		for _, j := range jobs {
			if j.ID == job.ID {
				job = j
				switch j.Status {
				case api.StatusDone:
					return true, nil
				case api.StatusFailed, api.StatusCancelled:
					return false, fmt.Errorf("scan job %s %s: %s", j.ID, j.Status, j.Error)
				}
			}
		}
		return false, nil
	})
	if err != nil {
		if job.Status == api.StatusFailed || job.Status == api.StatusCancelled {
			return &job, nil, fmt.Errorf("scan job %s %s: %s", job.ID, job.Status, job.Error)
		}
		return &job, nil, err
	}
	var res scan.Result
	if _, err := c.do(ctx, "GET", "/api/v1/scans/"+job.ScanID, nil, &res); err != nil {
		return &job, nil, err
	}
	return &job, &res, nil
}

// UpOptions configure Up.
type UpOptions struct {
	NoScan bool          // skip the first scan
	Source string        // location the agent reports (default AgentSource)
	Wait   time.Duration // how long each step may take (default 3 minutes)
	Log    io.Writer     // progress messages
}

// Result is what Up did.
type Result struct {
	Settings *Settings
	Agent    api.Agent
	Job      *api.Job
	Scan     *scan.Result
}

// Up starts the stack in a prepared directory, registers the agent and runs
// a first scan.
func Up(ctx context.Context, s *Settings, r Runner, o UpOptions) (*Result, error) {
	if o.Wait == 0 {
		o.Wait = 3 * time.Minute
	}
	if o.Source == "" {
		o.Source = AgentSource
	}
	logf := func(format string, a ...any) {
		if o.Log != nil {
			fmt.Fprintf(o.Log, format+"\n", a...)
		}
	}
	c := &Client{Base: s.URL(), Token: s.AdminToken}
	res := &Result{Settings: s}

	logf("Starting PostgreSQL and the server ...")
	if err := r.Compose(ctx, s.Dir, "up", "-d", "--wait", "postgres"); err != nil {
		return nil, err
	}
	if err := r.Compose(ctx, s.Dir, "up", "-d", "server"); err != nil {
		return nil, err
	}
	if err := c.WaitHealthy(ctx, o.Wait); err != nil {
		return nil, fmt.Errorf("%w (see: docker compose --project-directory %s logs server)", err, s.Dir)
	}
	logf("Registering the agent ...")
	if err := c.EnsureAgent(ctx, AgentName, s.TokenFile()); err != nil {
		return nil, err
	}
	// Recreate the agent so it reads a token that may have just been written.
	if err := r.Compose(ctx, s.Dir, "up", "-d", "--force-recreate", "agent"); err != nil {
		return nil, err
	}
	a, err := c.WaitAgent(ctx, AgentName, o.Source, o.Wait)
	if err != nil {
		return nil, fmt.Errorf("%w (see: docker compose --project-directory %s logs agent)", err, s.Dir)
	}
	res.Agent = a
	if o.NoScan {
		return res, nil
	}
	logf("Running the first scan of %s ...", s.ScanDir)
	job, sr, err := c.Scan(ctx, a.ID, o.Source, o.Wait)
	res.Job, res.Scan = job, sr
	if err != nil {
		return res, err
	}
	return res, nil
}
