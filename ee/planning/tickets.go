// SPDX-License-Identifier: FSL-1.1-ALv2

package planning

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/miteshpant/rewrap/pkg/plan"
	"github.com/miteshpant/rewrap/pkg/tickets"
	"github.com/miteshpant/rewrap/server"
	"github.com/miteshpant/rewrap/server/api"
)

// TicketsConfig connects the plan to Jira or ServiceNow. Credentials come
// from environment variables, never from the file.
type TicketsConfig struct {
	Jira       *JiraConfig       `json:"jira,omitempty"`
	ServiceNow *ServiceNowConfig `json:"servicenow,omitempty"`
	// Unassigned also opens tickets for places no application claims.
	Unassigned bool `json:"unassigned,omitempty"`
	// MaxNew caps tickets opened per sync (default 25).
	MaxNew int `json:"max_new,omitempty"`
	// AutoSync runs a sync on this interval (e.g. "1h"); empty: only on demand.
	AutoSync string `json:"auto_sync,omitempty"`
	// ReportURL links each ticket to the plan, e.g. https://rewrap.example.com/#/plan.
	ReportURL string `json:"report_url,omitempty"`
}

// JiraConfig is a Jira Cloud project. Credentials: REWRAP_JIRA_EMAIL and
// REWRAP_JIRA_TOKEN.
type JiraConfig struct {
	URL       string            `json:"url"`
	Project   string            `json:"project"`
	IssueType string            `json:"issue_type,omitempty"`
	Labels    []string          `json:"labels,omitempty"`
	Assignees map[string]string `json:"assignees,omitempty"` // owner → Jira accountId
}

// ServiceNowConfig is a ServiceNow table. Credentials: REWRAP_SERVICENOW_TOKEN,
// or REWRAP_SERVICENOW_USER and REWRAP_SERVICENOW_PASSWORD.
type ServiceNowConfig struct {
	URL           string            `json:"url"`
	Table         string            `json:"table,omitempty"`
	DefaultGroup  string            `json:"default_group,omitempty"`
	Fields        map[string]string `json:"fields,omitempty"`
	ResolveFields map[string]string `json:"resolve_fields,omitempty"`
}

const (
	ticketStateKey = "tickets_state"
	ticketLastKey  = "tickets_last"
)

// TicketRun is the outcome of a sync, kept for the UI.
type TicketRun struct {
	Time    time.Time        `json:"time"`
	By      string           `json:"by"`
	DryRun  bool             `json:"dry_run"`
	Actions []tickets.Action `json:"actions"`
	Error   string           `json:"error,omitempty"`
}

// Tracker builds the configured tracker, or explains what is missing.
func (c *TicketsConfig) Tracker() (tickets.Tracker, error) {
	switch {
	case c == nil || (c.Jira == nil && c.ServiceNow == nil):
		return nil, errors.New("no ticket system configured")
	case c.Jira != nil && c.ServiceNow != nil:
		return nil, errors.New("tickets: configure jira or servicenow, not both")
	case c.Jira != nil:
		j := &tickets.Jira{BaseURL: c.Jira.URL, Project: c.Jira.Project, IssueType: c.Jira.IssueType, Labels: c.Jira.Labels, Assignees: c.Jira.Assignees,
			Email: os.Getenv("REWRAP_JIRA_EMAIL"), Token: os.Getenv("REWRAP_JIRA_TOKEN")}
		if j.BaseURL == "" || j.Project == "" {
			return nil, errors.New("tickets.jira: url and project are required")
		}
		if j.Email == "" || j.Token == "" {
			return nil, errors.New("tickets.jira: set REWRAP_JIRA_EMAIL and REWRAP_JIRA_TOKEN for the server")
		}
		return j, nil
	default:
		s := &tickets.ServiceNow{BaseURL: c.ServiceNow.URL, Table: c.ServiceNow.Table, ResolveFields: c.ServiceNow.ResolveFields,
			Token: os.Getenv("REWRAP_SERVICENOW_TOKEN"), User: os.Getenv("REWRAP_SERVICENOW_USER"), Password: os.Getenv("REWRAP_SERVICENOW_PASSWORD")}
		s.Fields = map[string]string{}
		for k, v := range c.ServiceNow.Fields {
			s.Fields[k] = v
		}
		if c.ServiceNow.DefaultGroup != "" {
			s.Fields["assignment_group"] = c.ServiceNow.DefaultGroup
		}
		if s.BaseURL == "" {
			return nil, errors.New("tickets.servicenow: url is required")
		}
		if s.Token == "" && (s.User == "" || s.Password == "") {
			return nil, errors.New("tickets.servicenow: set REWRAP_SERVICENOW_TOKEN, or REWRAP_SERVICENOW_USER and REWRAP_SERVICENOW_PASSWORD, for the server")
		}
		return s, nil
	}
}

var syncMu sync.Mutex // one sync at a time

// SyncTickets brings the tracker in line with the current plan.
func (x *Extension) SyncTickets(ctx context.Context, by string, dryRun bool) (*TicketRun, error) {
	syncMu.Lock()
	defer syncMu.Unlock()
	run := &TicketRun{Time: x.Now().UTC(), By: by, DryRun: dryRun, Actions: []tickets.Action{}}
	tr, err := x.Tickets.Tracker()
	if err != nil {
		return nil, err
	}
	c, err := x.config()
	if err != nil {
		return nil, err
	}
	results, _, err := x.s.LatestResults()
	if err != nil {
		return nil, err
	}
	pl := plan.Build(results, c.Systems, c.Exceptions, x.Now(), c.Vendors...)
	st := tickets.State{}
	if v, _ := x.s.Setting(ticketStateKey); v != "" {
		json.Unmarshal([]byte(v), &st)
	}
	run.Actions, err = tickets.Sync(ctx, tr, pl, st, tickets.Options{DryRun: dryRun, MaxNew: x.Tickets.MaxNew, Unassigned: x.Tickets.Unassigned, ReportURL: x.Tickets.ReportURL, Now: x.Now()})
	if err != nil {
		run.Error = err.Error()
	}
	if run.Actions == nil {
		run.Actions = []tickets.Action{}
	}
	if !dryRun {
		b, _ := json.Marshal(st)
		x.s.SetSetting(ticketStateKey, string(b))
		counts := map[string]int{}
		for _, a := range run.Actions {
			counts[a.Kind]++
			if a.Error != "" {
				counts["failed"]++
			}
		}
		cb, _ := json.Marshal(counts)
		x.s.Audit(by, "tickets.sync", tr.Name(), string(cb))
	}
	rb, _ := json.Marshal(run)
	x.s.SetSetting(ticketLastKey, string(rb))
	return run, nil
}

func (x *Extension) ticketsStatus(w http.ResponseWriter, _ *http.Request, _ *api.Principal) {
	out := map[string]any{"configured": false}
	if tr, err := x.Tickets.Tracker(); err == nil {
		out["configured"], out["tracker"] = true, tr.Name()
		if x.Tickets.AutoSync != "" {
			out["auto_sync"] = x.Tickets.AutoSync
		}
	} else if x.Tickets != nil {
		out["error"] = err.Error()
	}
	if v, _ := x.s.Setting(ticketLastKey); v != "" {
		var run TicketRun
		if json.Unmarshal([]byte(v), &run) == nil {
			out["last"] = run
		}
	}
	server.WriteJSON(w, 200, out)
}

// ticketsSync previews (?apply=false, operators) or applies (?apply=true,
// administrators) a sync.
func (x *Extension) ticketsSync(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	apply := r.URL.Query().Get("apply") == "true"
	if apply && p.Role != api.RoleAdmin {
		server.WriteError(w, 403, "applying ticket changes needs an administrator; operators can preview")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	run, err := x.SyncTickets(ctx, api.Actor(p), !apply)
	if err != nil {
		server.WriteError(w, 400, err.Error())
		return
	}
	server.WriteJSON(w, 200, run)
}

// autoSync runs syncs on the configured interval until the process ends.
func (x *Extension) autoSync() error {
	if x.Tickets == nil || x.Tickets.AutoSync == "" {
		return nil
	}
	d, err := time.ParseDuration(x.Tickets.AutoSync)
	if err != nil || d < time.Minute {
		return fmt.Errorf("tickets.auto_sync %q: use a duration of at least 1m, such as 1h", x.Tickets.AutoSync)
	}
	if _, err := x.Tickets.Tracker(); err != nil {
		return err
	}
	go func() {
		t := time.NewTicker(d)
		defer t.Stop()
		for range t.C {
			ctx, cancel := context.WithTimeout(context.Background(), d)
			x.SyncTickets(ctx, "auto-sync", false)
			cancel()
		}
	}()
	return nil
}
