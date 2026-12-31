// SPDX-License-Identifier: FSL-1.1-ALv2

package planning

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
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
	// Tickets is every ticket this sync looked at, unchanged ones too, so
	// the Plan page can list them all (actions holds only the changes).
	Tickets []tickets.Action `json:"tickets,omitempty"`
	Error   string           `json:"error,omitempty"`
}

// creds are a tracker's credentials: from the environment for a file
// configuration, or decrypted from the database for one set in the browser.
type creds struct {
	JiraEmail, JiraToken        string
	SNToken, SNUser, SNPassword string
	envNames                    bool // say which environment variables are missing
	// client, when set, makes the tracker's requests: settings entered in
	// the browser on a multi-tenant server reach only public addresses.
	client *http.Client
}

func envCreds() creds {
	return creds{JiraEmail: os.Getenv("REWRAP_JIRA_EMAIL"), JiraToken: os.Getenv("REWRAP_JIRA_TOKEN"),
		SNToken: os.Getenv("REWRAP_SERVICENOW_TOKEN"), SNUser: os.Getenv("REWRAP_SERVICENOW_USER"), SNPassword: os.Getenv("REWRAP_SERVICENOW_PASSWORD"), envNames: true}
}

// Tracker builds the configured tracker with credentials from the
// environment, or explains what is missing.
func (c *TicketsConfig) Tracker() (tickets.Tracker, error) { return c.tracker(envCreds()) }

func (c *TicketsConfig) tracker(cr creds) (tickets.Tracker, error) {
	switch {
	case c == nil || (c.Jira == nil && c.ServiceNow == nil):
		return nil, errors.New("no ticket system configured")
	case c.Jira != nil && c.ServiceNow != nil:
		return nil, errors.New("tickets: configure jira or servicenow, not both")
	case c.Jira != nil:
		j := &tickets.Jira{BaseURL: c.Jira.URL, Project: c.Jira.Project, IssueType: c.Jira.IssueType, Labels: c.Jira.Labels, Assignees: c.Jira.Assignees,
			Email: cr.JiraEmail, Token: cr.JiraToken, HTTP: cr.client}
		if j.BaseURL == "" || j.Project == "" {
			return nil, errors.New("tickets.jira: url and project are required")
		}
		if j.Email == "" || j.Token == "" {
			if !cr.envNames {
				return nil, errors.New("tickets.jira: the account email and API token are required")
			}
			return nil, errors.New("tickets.jira: set REWRAP_JIRA_EMAIL and REWRAP_JIRA_TOKEN for the server")
		}
		return j, nil
	default:
		s := &tickets.ServiceNow{BaseURL: c.ServiceNow.URL, Table: c.ServiceNow.Table, ResolveFields: c.ServiceNow.ResolveFields,
			Token: cr.SNToken, User: cr.SNUser, Password: cr.SNPassword, HTTP: cr.client}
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
			if !cr.envNames {
				return nil, errors.New("tickets.servicenow: a token, or a user and password, is required")
			}
			return nil, errors.New("tickets.servicenow: set REWRAP_SERVICENOW_TOKEN, or REWRAP_SERVICENOW_USER and REWRAP_SERVICENOW_PASSWORD, for the server")
		}
		return s, nil
	}
}

// TicketTracker returns the ticket system configured for the plan (in the
// team configuration or from the browser), so other features can file
// tickets in the same place.
func (x *Extension) TicketTracker() (tickets.Tracker, error) {
	tc, cr, _, err := x.effectiveTickets()
	if err != nil {
		return nil, err
	}
	return tc.tracker(cr)
}

// SyncTickets brings the tracker in line with the current plan.
func (x *Extension) SyncTickets(ctx context.Context, by string, dryRun bool) (*TicketRun, error) {
	x.syncMu.Lock()
	defer x.syncMu.Unlock()
	// One sync at a time across servers sharing the database, so no ticket
	// is created twice.
	unlock, ok := x.s.ClusterLock("tickets-sync", 2*time.Minute)
	if !ok {
		return nil, errors.New("another server is syncing tickets; try again in a few minutes")
	}
	defer unlock()
	run := &TicketRun{Time: x.Now().UTC(), By: by, DryRun: dryRun, Actions: []tickets.Action{}}
	tc, cr, _, err := x.effectiveTickets()
	if err != nil {
		return nil, err
	}
	tr, err := tc.tracker(cr)
	if err != nil {
		return nil, err
	}
	c, err := x.config()
	if err != nil {
		return nil, err
	}
	// Ticket groups are built while the scans stream: each keeps the
	// findings its ticket lists, counts and a digest, never the whole
	// inventory, so memory follows the number of tickets, not findings.
	var pl *plan.Plan
	col := tickets.NewCollector(tc.Unassigned, 0)
	x.s.Heavy(func() {
		var l *server.Latest
		if l, err = x.s.Latest(); err != nil {
			return
		}
		pl = plan.BuildSeq(l.Results(), c.Systems, c.Exceptions, x.Now(), plan.BuildOptions{MaxItems: 1, OnItem: col.Add}, c.Vendors...)
		err = l.Err
	})
	if err != nil {
		return nil, err
	}
	st := tickets.State{}
	if v, _ := x.s.Setting(ticketStateKey); v != "" {
		json.Unmarshal([]byte(v), &st)
	}
	groups := col.Groups(pl)
	trafficUnknown := true
	if t, terr := x.s.Traffic(nil); terr == nil && t.Sources > 0 {
		trafficUnknown = false
		if sum := plan.TrafficByApplication(t.Coverage, c.Systems, c.TrafficMinShare); sum != nil {
			by := map[string]*plan.AppTraffic{}
			for i := range sum.Applications {
				by[sum.Applications[i].System] = &sum.Applications[i]
			}
			for i := range groups {
				groups[i].Traffic = by[groups[i].System.ID]
			}
		}
	}
	run.Actions, err = tickets.SyncGroups(ctx, tr, groups, st, tickets.Options{DryRun: dryRun, TrafficUnknown: trafficUnknown, MaxNew: tc.MaxNew, Unassigned: tc.Unassigned, ReportURL: tc.ReportURL, Now: x.Now(), KeepUnchanged: true, PlaceRescanned: pl.PlaceRescanned})
	if err != nil {
		run.Error = err.Error()
	}
	run.Tickets, run.Actions = run.Actions, nil
	for _, a := range run.Tickets {
		if !a.Kept {
			run.Actions = append(run.Actions, a)
		}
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
	tc, cr, source, err := x.effectiveTickets()
	out["source"] = source
	if err != nil {
		out["error"] = err.Error()
	} else if tr, err := tc.tracker(cr); err == nil {
		out["configured"], out["tracker"] = true, tr.Name()
		if tc.AutoSync != "" {
			out["auto_sync"] = tc.AutoSync
		}
	} else if source != "none" {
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

// autoSync checks once a minute whether a sync is due under the current
// configuration (from the file or the browser) and runs it.
// ticketAutoKey holds when tickets were last synced automatically, by any
// server.
const ticketAutoKey = "ee_tickets_auto_last"

func (x *Extension) autoSync() error {
	if x.Tickets != nil && x.Tickets.AutoSync != "" {
		// A file configuration is checked at start, as before.
		if _, err := parseAutoSync(x.Tickets.AutoSync); err != nil {
			return err
		}
		if _, err := x.Tickets.Tracker(); err != nil {
			return err
		}
	}
	go func() {
		var last time.Time
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for range t.C {
			tc, _, _, err := x.effectiveTickets()
			if err != nil || tc == nil || tc.AutoSync == "" {
				continue
			}
			d, err := parseAutoSync(tc.AutoSync)
			if err != nil || time.Since(last) < d {
				continue
			}
			// Servers sharing the database take turns: the last run's time
			// is shared, and only one server runs a sync.
			unlock, ok := x.s.TryClusterLock("tickets-auto-sync")
			if !ok {
				continue
			}
			if v, _ := x.s.Setting(ticketAutoKey); v != "" {
				if t, err := time.Parse(time.RFC3339Nano, v); err == nil && time.Since(t) < d {
					last = t
					unlock()
					continue
				}
			}
			last = time.Now()
			x.s.SetSetting(ticketAutoKey, last.UTC().Format(time.RFC3339Nano))
			ctx, cancel := context.WithTimeout(context.Background(), d)
			x.SyncTickets(ctx, "auto-sync", false)
			cancel()
			unlock()
		}
	}()
	return nil
}

func parseAutoSync(v string) (time.Duration, error) {
	d, err := time.ParseDuration(v)
	if err != nil || d < time.Minute {
		return 0, fmt.Errorf("tickets.auto_sync %q: use a duration of at least 1m, such as 1h", v)
	}
	return d, nil
}
