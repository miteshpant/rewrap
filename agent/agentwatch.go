// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/agentwatch"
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
}

type watchState struct {
	interval, logsSince time.Duration
	last                time.Time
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
	if w == nil || now.Sub(w.last) < w.interval {
		return nil
	}
	w.last = now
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
