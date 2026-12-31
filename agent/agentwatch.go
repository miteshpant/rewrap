// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miteshpant/rewrap/pkg/agentwatch"
	"github.com/miteshpant/rewrap/pkg/scan"
)

// AgentWatchConfig turns on the AI agent inventory on this machine
// (docs/agentwatch.md): which agents are installed and running, what they
// may do, which keys they can reach. It reads agent configurations and the
// process list and keeps metadata only. Off unless enabled.
type AgentWatchConfig struct {
	Enabled bool `json:"enabled"`
	// Interval between reports (default 6h).
	Interval string `json:"interval,omitempty"`
	// Logs also reads the agents' own session logs for keys they touched
	// (opt-in; tool, path and time only), from LogsSince back (default 30d).
	Logs      bool   `json:"logs,omitempty"`
	LogsSince string `json:"logs_since,omitempty"`
	// Homes limits the home folders read, as USER=PATH (default: every
	// user's when the agent runs as an administrator, else its own).
	Homes []string `json:"homes,omitempty"`
	// FamiliesFile is a JSON file of custom agent families. The control
	// plane's families (set by an administrator) are added to them.
	FamiliesFile string `json:"families_file,omitempty"`
	// NoSweep skips looking through home folders for MCP configurations
	// outside the known agents' folders.
	NoSweep bool `json:"no_sweep,omitempty"`
	// AlertInterval, with Logs on, checks the agents' logs this often (at
	// least 1m) between full reports and sends each key or credential file
	// an agent touched to the control plane at once, for alerts.
	AlertInterval string `json:"alert_interval,omitempty"`
}

type watchState struct {
	interval, logsSince, alertEvery time.Duration
	last, lastAlert                 time.Time

	// secrets are the keys and keystores this agent's own newest scan of
	// each location found: agentwatch counts them in an AI agent's reach,
	// as rewrap agents --with does (TR-4).
	mu      sync.Mutex
	secrets map[string][]agentwatch.Secret
}

// noteScan keeps the keys a scan of location found, for agentwatch.
func (w *watchState) noteScan(location string, res *scan.Result) {
	if w == nil || res == nil {
		return
	}
	b, err := json.Marshal(res)
	if err != nil {
		return
	}
	s, err := agentwatch.ParseScan(b, "")
	if err != nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.secrets == nil {
		w.secrets = map[string][]agentwatch.Secret{}
	}
	w.secrets[location] = s
}

// scanSecrets is every key the newest scans found.
func (w *watchState) scanSecrets() []agentwatch.Secret {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []agentwatch.Secret
	for _, s := range w.secrets {
		out = append(out, s...)
	}
	return out
}

func parseWatch(c *AgentWatchConfig) (*watchState, error) {
	if c == nil || !c.Enabled {
		return nil, nil
	}
	w := &watchState{interval: 6 * time.Hour, logsSince: 30 * 24 * time.Hour}
	if c.Interval != "" {
		d, err := time.ParseDuration(c.Interval)
		if err != nil || d < time.Minute {
			return nil, fmt.Errorf("agent: agentwatch.interval: %q is not a duration of a minute or more", c.Interval)
		}
		w.interval = d
	}
	if c.LogsSince != "" {
		days, ok := strings.CutSuffix(c.LogsSince, "d")
		n, err := strconv.Atoi(days)
		if !ok || err != nil || n <= 0 {
			return nil, fmt.Errorf("agent: agentwatch.logs_since: %q is not a number of days like 30d", c.LogsSince)
		}
		w.logsSince = time.Duration(n) * 24 * time.Hour
	}
	if c.AlertInterval != "" {
		d, err := time.ParseDuration(c.AlertInterval)
		if err != nil || d < time.Minute {
			return nil, fmt.Errorf("agent: agentwatch.alert_interval: %q is not a duration of a minute or more", c.AlertInterval)
		}
		if !c.Logs {
			return nil, fmt.Errorf("agent: agentwatch.alert_interval needs logs: true (alerts come from the agents' own logs)")
		}
		w.alertEvery = d
	}
	for _, h := range c.Homes {
		if u, p, ok := strings.Cut(h, "="); !ok || u == "" || p == "" {
			return nil, fmt.Errorf("agent: agentwatch.homes: %q is not USER=PATH", h)
		}
	}
	return w, nil
}

// watch reports the AI agents on this machine when the interval has passed.
func (a *Agent) watch(ctx context.Context, now time.Time) error {
	w := a.watchState
	if w == nil {
		return nil
	}
	if now.Sub(w.last) < w.interval {
		return a.watchEvents(ctx, now)
	}
	w.last, w.lastAlert = now, now
	o := agentwatch.Options{Logs: a.cfg.AgentWatch.Logs, LogsSince: now.Add(-w.logsSince), NoSweep: a.cfg.AgentWatch.NoSweep}
	for _, h := range a.cfg.AgentWatch.Homes {
		u, p, _ := strings.Cut(h, "=")
		o.Homes = append(o.Homes, agentwatch.Home{User: u, Path: p})
	}
	if f := a.cfg.AgentWatch.FamiliesFile; f != "" {
		fams, err := agentwatch.LoadFamilies(f)
		if err != nil {
			return fmt.Errorf("agentwatch: %w", err)
		}
		o.Families = fams
	}
	// Families the control plane pushes; a server without them answers 404.
	var pushed json.RawMessage
	if err := a.call(ctx, "GET", "/api/v1/agent/agentwatch/families", nil, &pushed); err == nil && len(pushed) > 0 {
		if fams, err := agentwatch.ParseFamilies(pushed); err == nil {
			o.Families = mergeFamilies(o.Families, fams)
		} else {
			a.Log.Warn("agentwatch: the control plane's families are not valid", "err", err)
		}
	}
	o.Protected = a.protectedPaths(ctx)
	o.Secrets = w.scanSecrets()
	rep, err := agentwatch.Scan(o)
	if err != nil {
		return fmt.Errorf("agentwatch: %w", err)
	}
	rep.Version = a.version
	var out struct {
		Violations int `json:"violations"`
	}
	if err := a.call(ctx, "POST", "/api/v1/agent/agentwatch", rep, &out); err != nil {
		return fmt.Errorf("agentwatch: %w", err)
	}
	a.Log.Info("agentwatch report", "agents", len(rep.Agents), "violations", out.Violations)
	return nil
}

// mergeFamilies adds the control plane's families to the local file's; a
// local family with the same id wins (it is the more specific).
func mergeFamilies(local, pushed []agentwatch.Family) []agentwatch.Family {
	seen := map[string]bool{}
	for _, f := range local {
		seen[f.ID] = true
	}
	out := append([]agentwatch.Family(nil), local...)
	for _, f := range pushed {
		if !seen[f.ID] {
			out = append(out, f)
		}
	}
	return out
}

// watchEvents sends what the agents' logs show since the last check: the
// fast path for alerts between full reports.
func (a *Agent) watchEvents(ctx context.Context, now time.Time) error {
	w := a.watchState
	if w.alertEvery == 0 || now.Sub(w.lastAlert) < w.alertEvery {
		return nil
	}
	since := w.lastAlert
	w.lastAlert = now
	o := agentwatch.Options{}
	for _, h := range a.cfg.AgentWatch.Homes {
		u, p, _ := strings.Cut(h, "=")
		o.Homes = append(o.Homes, agentwatch.Home{User: u, Path: p})
	}
	o.Protected = a.protectedPaths(ctx)
	evs, err := agentwatch.Events(o, since)
	if err != nil {
		return fmt.Errorf("agentwatch events: %w", err)
	}
	var fresh []agentwatch.Event
	for _, e := range evs {
		if e.Time.After(since) {
			fresh = append(fresh, e)
		}
	}
	if len(fresh) == 0 {
		return nil
	}
	if err := a.call(ctx, "POST", "/api/v1/agent/agentwatch/events", fresh, nil); err != nil {
		w.lastAlert = since // try these again next time
		return fmt.Errorf("agentwatch events: %w", err)
	}
	a.Log.Info("agentwatch events sent", "events", len(fresh))
	return nil
}

// protectedPaths are the control plane's protected paths, so the agents'
// logs record any file touched there. A server without them (older, or no
// agentwatch extension) answers 404: then keys and credentials only.
func (a *Agent) protectedPaths(ctx context.Context) []string {
	var out struct {
		Paths []string `json:"protected_paths"`
	}
	if err := a.call(ctx, "GET", "/api/v1/agent/agentwatch/protected", nil, &out); err != nil {
		return nil
	}
	return out.Paths
}
