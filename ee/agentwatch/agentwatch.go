// Package agentwatch adds the AI agents view to rewrap-server: reports from
// rewrap-agentwatch and rewrap-agent (which agents run on which machine,
// what they may do, which secrets they can reach, who owns them), checked
// against one central policy, with an audit event for every new violation,
// tickets per owner, and an export for AI-security platforms.
//
// SPDX-License-Identifier: FSL-1.1-ALv2
package agentwatch

import (
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	aw "github.com/miteshpant/rewrap/pkg/agentwatch"
	"github.com/miteshpant/rewrap/pkg/tickets"
	"github.com/miteshpant/rewrap/server"
	"github.com/miteshpant/rewrap/server/api"
)

const (
	policyKey      = "agentwatch_policy"
	familiesKey    = "agentwatch_families"
	ticketStateKey = "agentwatch_ticket_state"
	planKey        = "plan_config" // the planning extension's systems
	maxReport      = 8 << 20
)

// Extension implements server.Extension.
type Extension struct {
	// Tracker returns the ticket system (the plan's); nil disables tickets.
	Tracker func() (tickets.Tracker, error)
	Now     func() time.Time
	// AllowPrivateAlerts lets alert webhooks point at this machine or a
	// private network (an internal SIEM). Also on with
	// REWRAP_ALERTS_ALLOW_PRIVATE=1.
	AllowPrivateAlerts bool

	s      *server.Server
	db     *server.DB
	alerts *alerter
}

// Name implements server.Extension.
func (*Extension) Name() string { return "agentwatch" }

const schema = `
CREATE TABLE IF NOT EXISTS ee_agentwatch_reports (
  id TEXT PRIMARY KEY, host TEXT NOT NULL, source TEXT NOT NULL, received TEXT NOT NULL, report TEXT NOT NULL);
`

// Register implements server.Extension.
func (x *Extension) Register(s *server.Server) error {
	x.s, x.db = s, s.DB()
	if x.Now == nil {
		x.Now = time.Now
	}
	if err := x.db.ExecSchema(schema); err != nil {
		return err
	}
	x.alerts = newAlerter(x.Now)
	x.alerts.publicOnly = s.PublicOutboundOnly()
	if err := x.sealStoredURLs(); err != nil {
		return fmt.Errorf("agentwatch: sealing the stored alert URLs: %w", err)
	}
	switch strings.ToLower(os.Getenv("REWRAP_ALERTS_ALLOW_PRIVATE")) {
	case "1", "true", "yes":
		x.AllowPrivateAlerts = true
	}
	// A single-organization server keeps reaching webhook receivers on its
	// own network (an internal SIEM), as before; a multi-tenant one sends
	// alerts only to public addresses unless REWRAP_ALERTS_ALLOW_PRIVATE.
	x.alerts.allowPrivate = x.AllowPrivateAlerts || !x.alerts.publicOnly
	s.Route("POST /api/v1/agent/agentwatch", api.RoleAgent, x.agentUpload)
	s.Route("POST /api/v1/ee/agentwatch/reports", api.RoleOperator, x.upload)
	s.Route("DELETE /api/v1/ee/agentwatch/reports/{id}", api.RoleAdmin, x.deleteReport)
	s.Route("GET /api/v1/ee/agentwatch", api.RoleViewer, x.view)
	s.Route("GET /api/v1/ee/agentwatch/export", api.RoleViewer, x.export)
	s.Route("GET /api/v1/ee/agentwatch/policy", api.RoleViewer, x.getPolicy)
	s.Route("PUT /api/v1/ee/agentwatch/policy", api.RoleAdmin, x.putPolicy)
	s.Route("POST /api/v1/ee/agentwatch/tickets", api.RoleOperator, x.ticketsSync)
	s.Route("GET /api/v1/ee/agentwatch/families", api.RoleViewer, x.getFamilies)
	s.Route("PUT /api/v1/ee/agentwatch/families", api.RoleAdmin, x.putFamilies)
	s.Route("GET /api/v1/agent/agentwatch/families", api.RoleAgent, x.getFamilies)
	s.Route("GET /api/v1/agent/agentwatch/protected", api.RoleAgent, x.getProtected)
	s.Route("POST /api/v1/agent/agentwatch/events", api.RoleAgent, x.agentEvents)
	s.Route("GET /api/v1/ee/agentwatch/enforce", api.RoleViewer, x.enforce)
	s.Route("GET /api/v1/ee/agentwatch/alerts", api.RoleViewer, x.getAlerts)
	s.Route("PUT /api/v1/ee/agentwatch/alerts", api.RoleAdmin, x.putAlerts)
	s.Route("POST /api/v1/ee/agentwatch/alerts/test", api.RoleAdmin, x.testAlerts)
	return nil
}

// ---------------------------------------------------------------- reports

func (x *Extension) agentUpload(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	x.store(w, r, p, "agent:"+p.ID)
}

// agentHost is the host an agent's report is shown under: the host it
// names when that is the agent's own (its registered host name or agent
// name), else the agent's registered host name, or its name. An agent
// cannot pass its report, and the alerts that follow from it, off as
// another machine's (review SRV-11).
func (x *Extension) agentHost(agentID, claimed string) string {
	var name, hostname string
	if err := x.db.QueryRow(`SELECT name, COALESCE(hostname,'') FROM agents WHERE id = ?`, agentID).Scan(&name, &hostname); err != nil {
		return claimed
	}
	short := func(h string) string {
		h = strings.ToLower(strings.TrimSuffix(h, "."))
		if i := strings.IndexByte(h, '.'); i > 0 {
			h = h[:i]
		}
		return h
	}
	c := short(claimed)
	if c != "" && (c == short(hostname) || c == short(name)) {
		return claimed
	}
	if hostname != "" {
		return hostname
	}
	return name
}

// trustAgent makes a report from an agent token speak only for that
// agent's machine: the host is the agent's own (agentHost), and owners
// are worked out by the server, never taken from what the agent claims.
func (x *Extension) trustAgent(rep *aw.Report, p *api.Principal) {
	host := x.agentHost(p.ID, rep.Host)
	if host != "" && host != rep.Host {
		rep.Notes = append(rep.Notes, fmt.Sprintf("the report named its machine %q; the server recorded it under the agent's own host %q", clip(rep.Host, 100), host))
		rep.Host = host
	}
	for i := range rep.Agents {
		rep.Agents[i].Owner = aw.Owner{}
	}
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

func (x *Extension) upload(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	x.store(w, r, p, "")
}

func (x *Extension) store(w http.ResponseWriter, r *http.Request, p *api.Principal, id string) {
	b, err := io.ReadAll(io.LimitReader(r.Body, maxReport+1))
	if err != nil {
		server.WriteError(w, 400, err.Error())
		return
	}
	if len(b) > maxReport {
		server.WriteError(w, 413, "report larger than 8 MB")
		return
	}
	var rep aw.Report
	if err := json.Unmarshal(b, &rep); err != nil || rep.Tool != "rewrap-agentwatch" || rep.Host == "" {
		server.WriteError(w, 400, "not a rewrap-agentwatch report (rewrap-agentwatch agents --format json)")
		return
	}
	if id == "" {
		id = "upload:" + strings.ToLower(rep.Host)
	} else if p.Role == api.RoleAgent {
		x.trustAgent(&rep, p)
	}
	// Reports from older agents kept an MCP server's whole command line:
	// nothing that could be a credential is stored.
	rep.Redact()
	before := map[string]bool{}
	if old, err := x.load(id); err == nil && old != nil {
		x.reassess(old)
		for _, k := range violationKeys(old) {
			before[k] = true
		}
	}
	norm, _ := json.Marshal(rep)
	now := x.Now().UTC().Format(time.RFC3339)
	if _, err := x.db.Exec(`INSERT INTO ee_agentwatch_reports(id, host, source, received, report) VALUES(?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET host = excluded.host, source = excluded.source, received = excluded.received, report = excluded.report`,
		id, rep.Host, api.Actor(p), now, string(norm)); err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	x.reassess(&rep)
	var alerts []Alert
	nv, newOnes := 0, 0
	for _, a := range rep.Agents {
		for _, v := range a.Violations {
			nv++
			k := violationKey(rep.Host, a, v)
			if before[k] || !aw.SeverityAtLeast(v.Severity, "medium") {
				continue
			}
			newOnes++
			x.s.Audit(api.Actor(p), "agentwatch.violation", rep.Host+"/"+a.User+"/"+a.Family, v.Severity+" "+v.Rule+": "+v.Message)
			alerts = append(alerts, Alert{Time: x.Now().UTC(), Severity: v.Severity, Rule: v.Rule, Message: v.Message, Host: rep.Host, User: a.User, Agent: a.Name, Source: "report"})
		}
	}
	// MCP configurations outside the agents' folders, and possible agents
	// Rewrap does not recognize, alert the same way.
	for _, o := range otherViolations(&rep) {
		nv++
		k := o.key(rep.Host)
		if before[k] || !aw.SeverityAtLeast(o.v.Severity, "medium") {
			continue
		}
		newOnes++
		x.s.Audit(api.Actor(p), "agentwatch.violation", rep.Host+"/"+o.user+"/"+o.what, o.v.Severity+" "+o.v.Rule+": "+o.v.Message)
		alerts = append(alerts, Alert{Time: x.Now().UTC(), Severity: o.v.Severity, Rule: o.v.Rule, Message: o.v.Message, Host: rep.Host, User: o.user, Agent: o.what, Source: "report"})
	}
	x.s.Audit(api.Actor(p), "agentwatch.report", rep.Host, fmt.Sprintf("%d agents, %d violations (%d new)", len(rep.Agents), nv, newOnes))
	x.raise(r.Context(), id, api.Actor(p), alerts)
	server.WriteJSON(w, 200, map[string]any{"id": id, "host": rep.Host, "agents": len(rep.Agents), "violations": nv, "new_violations": newOnes})
}

func violationKey(host string, a aw.Agent, v aw.Violation) string {
	return strings.Join([]string{host, a.User, a.Family, v.Rule, v.Message}, "|")
}

func violationKeys(r *aw.Report) []string {
	var out []string
	for _, a := range r.Agents {
		for _, v := range a.Violations {
			out = append(out, violationKey(r.Host, a, v))
		}
	}
	for _, o := range otherViolations(r) {
		out = append(out, o.key(r.Host))
	}
	return out
}

// otherViolation is a violation of an MCP configuration outside the
// agents' folders, or of a possible agent Rewrap does not recognize.
type otherViolation struct {
	user, what string
	v          aw.Violation
}

func (o otherViolation) key(host string) string {
	return strings.Join([]string{host, o.user, o.what, o.v.Rule, o.v.Message}, "|")
}

func otherViolations(r *aw.Report) []otherViolation {
	var out []otherViolation
	for _, c := range r.MCPConfigs {
		for _, v := range c.Violations {
			out = append(out, otherViolation{user: c.User, what: "MCP configuration " + c.Path, v: v})
		}
	}
	for _, u := range r.Unknown {
		for _, v := range u.Violations {
			// The process id changes with every start: the program names it.
			out = append(out, otherViolation{user: u.User, what: "unrecognized agent " + u.Exe, v: aw.Violation{Rule: v.Rule, Severity: v.Severity, Message: unknownMessage(u)}})
		}
	}
	return out
}

// unknownMessage describes a possible agent without its process id, so
// that the same program started again is not a new alert.
func unknownMessage(u aw.UnknownAgent) string {
	return fmt.Sprintf("%s (account %s) looks like an AI agent Rewrap does not recognize (%s)", u.Exe, u.User, strings.Join(u.Signals, ", "))
}

func (x *Extension) load(id string) (*aw.Report, error) {
	var s string
	err := x.db.QueryRow(`SELECT report FROM ee_agentwatch_reports WHERE id = ?`, id).Scan(&s)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var r aw.Report
	return &r, json.Unmarshal([]byte(s), &r)
}

// stored is one machine's latest report, as received.
type stored struct {
	ID       string     `json:"id"`
	Host     string     `json:"host"`
	Source   string     `json:"source"`
	Received string     `json:"received"`
	Report   *aw.Report `json:"-"`
}

func (x *Extension) all() ([]stored, error) {
	rows, err := x.db.Query(`SELECT id, host, source, received, report FROM ee_agentwatch_reports ORDER BY host, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []stored
	for rows.Next() {
		var s stored
		var body string
		if err := rows.Scan(&s.ID, &s.Host, &s.Source, &s.Received, &body); err != nil {
			return nil, err
		}
		s.Report = &aw.Report{}
		if json.Unmarshal([]byte(body), s.Report) != nil {
			continue
		}
		s.Report.Redact() // stored before reports were cleaned
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	pol, people, systems := x.context()
	for _, s := range out {
		s.Report.Reassess(pol, people, systems)
	}
	return out, nil
}

func (x *Extension) deleteReport(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	id := r.PathValue("id")
	res, err := x.db.Exec(`DELETE FROM ee_agentwatch_reports WHERE id = ?`, id)
	if err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		server.WriteError(w, 404, "no such report")
		return
	}
	x.s.Audit(api.Actor(p), "agentwatch.report.delete", id, "")
	w.WriteHeader(204)
}

// ---------------------------------------------------------------- policy, people, systems

func (x *Extension) policy() (aw.Policy, error) {
	v, err := x.s.Setting(policyKey)
	if err != nil || v == "" {
		return aw.Baseline(), err
	}
	// A policy saved by an earlier version may hold a protected path that
	// is now refused (one that covers every file): it keeps loading, with
	// that path left out, rather than failing and dropping every rule.
	return aw.ParseStoredPolicy([]byte(v), "organization")
}

// context returns the central policy, people from the user directory
// (single sign-on and SCIM accounts: an OS account matches the part of a
// person's email before the @) and the planning file's systems.
func (x *Extension) context() (aw.Policy, []aw.Person, []aw.System) {
	pol, err := x.policy()
	if err != nil {
		pol = aw.Baseline()
	}
	var people []aw.Person
	if rows, err := x.db.Query(`SELECT COALESCE(email,''), COALESCE(name,'') FROM ee_users WHERE disabled = 0`); err == nil {
		for rows.Next() {
			var email, name string
			if rows.Scan(&email, &name) == nil && strings.Contains(email, "@") {
				people = append(people, aw.Person{User: strings.SplitN(email, "@", 2)[0], Email: email, Name: name})
			}
		}
		rows.Close()
	}
	var systems []aw.System
	if v, _ := x.s.Setting(planKey); v != "" {
		var c struct {
			Systems []aw.System `json:"systems"`
		}
		if json.Unmarshal([]byte(v), &c) == nil {
			systems = c.Systems
		}
	}
	return pol, people, systems
}

func (x *Extension) reassess(r *aw.Report) {
	pol, people, systems := x.context()
	r.Reassess(pol, people, systems)
}

func (x *Extension) getPolicy(w http.ResponseWriter, _ *http.Request, _ *api.Principal) {
	p, err := x.policy()
	if err != nil {
		server.WriteError(w, 500, "the stored policy cannot be read: "+err.Error())
		return
	}
	server.WriteJSON(w, 200, p)
}

func (x *Extension) putPolicy(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		server.WriteError(w, 400, err.Error())
		return
	}
	pol, err := aw.ParsePolicy(b, "organization")
	if err != nil {
		server.WriteError(w, 400, "policy: "+err.Error())
		return
	}
	norm, _ := json.Marshal(pol)
	if err := x.s.SetSetting(policyKey, string(norm)); err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	x.s.Audit(api.Actor(p), "agentwatch.policy.update", pol.Name, string(norm))
	server.WriteJSON(w, 200, pol)
}

// ---------------------------------------------------------------- view

// Row is one agent on one machine, as the view and the CSV list it.
type Row struct {
	Host       string         `json:"host"`
	ReportID   string         `json:"report_id"`
	Received   string         `json:"received"`
	Agent      aw.Agent       `json:"agent"`
	Worst      string         `json:"worst,omitempty"` // the most severe violation
	OwnerLabel string         `json:"owner_label"`
	Counts     map[string]int `json:"counts"`
}

// View is what the AI agents page shows.
type View struct {
	Policy   string         `json:"policy"`
	Machines []stored       `json:"machines"`
	Agents   []Row          `json:"agents"`
	Totals   map[string]int `json:"totals"`
	ByOwner  []OwnerCount   `json:"by_owner"`
	// MCPConfigs are MCP configurations found outside known agents'
	// folders, with the machine they are on.
	MCPConfigs []MachineMCP `json:"mcp_configs"`
	// Unknown are processes that look like AI agents Rewrap does not
	// recognize.
	Unknown []MachineUnknown `json:"unknown_agents"`
	// Alerts are the latest alerts raised (newest first).
	Alerts []Alert `json:"alerts"`
}

// MachineUnknown is a possible AI agent on a machine.
type MachineUnknown struct {
	Host string `json:"host"`
	aw.UnknownAgent
}

// MachineMCP is an MCP configuration found on a machine.
type MachineMCP struct {
	Host string `json:"host"`
	aw.MCPConfig
}

// OwnerCount sums one owner's agents and violations.
type OwnerCount struct {
	Owner      string `json:"owner"`
	Agents     int    `json:"agents"`
	Violations int    `json:"violations"`
	Worst      string `json:"worst,omitempty"`
}

func ownerLabel(o aw.Owner) string {
	switch {
	case o.Person != "":
		return o.Person
	case o.SystemOwner != "":
		return o.SystemOwner
	case o.Team != "":
		return o.Team
	}
	return "unowned"
}

func (x *Extension) build() (*View, error) {
	ms, err := x.all()
	if err != nil {
		return nil, err
	}
	v := &View{Policy: aw.Baseline().Name, Machines: ms, Agents: []Row{}, Totals: map[string]int{}, ByOwner: []OwnerCount{}, MCPConfigs: []MachineMCP{}, Unknown: []MachineUnknown{}}
	if v.Machines == nil {
		v.Machines = []stored{}
	}
	owners := map[string]*OwnerCount{}
	for _, m := range ms {
		v.Policy = m.Report.Policy
		v.Totals["unknown_agents"] += len(m.Report.Unknown)
		for _, u := range m.Report.Unknown {
			v.Unknown = append(v.Unknown, MachineUnknown{Host: m.Report.Host, UnknownAgent: u})
			for _, vi := range u.Violations {
				v.Totals["violations_"+vi.Severity]++
			}
		}
		for _, c := range m.Report.MCPConfigs {
			v.MCPConfigs = append(v.MCPConfigs, MachineMCP{Host: m.Report.Host, MCPConfig: c})
			v.Totals["mcp_configs"]++
			v.Totals["plaintext_credentials"] += len(c.Credentials)
			for _, vi := range c.Violations {
				v.Totals["violations_"+vi.Severity]++
			}
		}
		for _, a := range m.Report.Agents {
			row := Row{Host: m.Report.Host, ReportID: m.ID, Received: m.Received, Agent: a, OwnerLabel: ownerLabel(a.Owner), Counts: map[string]int{}}
			for _, vi := range a.Violations {
				row.Counts[vi.Severity]++
				v.Totals["violations_"+vi.Severity]++
				if row.Worst == "" || aw.SeverityAtLeast(vi.Severity, row.Worst) && vi.Severity != row.Worst {
					row.Worst = vi.Severity
				}
			}
			v.Totals["agents"]++
			if a.Running {
				v.Totals["running"]++
			}
			if a.Capabilities.Bypass() {
				v.Totals["bypass"]++
			}
			if len(a.Reach) > 0 {
				v.Totals["reach_secrets"]++
			}
			if !a.Owner.Known {
				v.Totals["unowned"]++
			}
			v.Totals["mcp_servers"] += len(a.MCPServers)
			v.Totals["plaintext_credentials"] += len(a.Credentials)
			oc := owners[row.OwnerLabel]
			if oc == nil {
				oc = &OwnerCount{Owner: row.OwnerLabel}
				owners[row.OwnerLabel] = oc
			}
			oc.Agents++
			oc.Violations += len(a.Violations)
			if row.Worst != "" && (oc.Worst == "" || aw.SeverityAtLeast(row.Worst, oc.Worst)) {
				oc.Worst = row.Worst
			}
			v.Agents = append(v.Agents, row)
		}
	}
	// Machines are hosts, not reports: two agents on one computer (the
	// lab's agent and another watching other homes) are one machine (TR-18).
	hosts := map[string]bool{}
	for _, m := range ms {
		hosts[strings.ToLower(m.Host)] = true
	}
	v.Totals["machines"] = len(hosts)
	v.Alerts = x.recentAlerts()
	sev := func(s string) int {
		for i, x := range aw.Severities {
			if x == s {
				return i + 1
			}
		}
		return 0
	}
	sort.SliceStable(v.Agents, func(i, j int) bool { return sev(v.Agents[i].Worst) > sev(v.Agents[j].Worst) })
	for _, oc := range owners {
		v.ByOwner = append(v.ByOwner, *oc)
	}
	sort.Slice(v.ByOwner, func(i, j int) bool {
		if sev(v.ByOwner[i].Worst) != sev(v.ByOwner[j].Worst) {
			return sev(v.ByOwner[i].Worst) > sev(v.ByOwner[j].Worst)
		}
		if v.ByOwner[i].Violations != v.ByOwner[j].Violations {
			return v.ByOwner[i].Violations > v.ByOwner[j].Violations
		}
		return v.ByOwner[i].Owner < v.ByOwner[j].Owner
	})
	return v, nil
}

func (x *Extension) view(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	v, err := x.build()
	if err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	if r.URL.Query().Get("format") == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="ai-agents.csv"`)
		cw := csv.NewWriter(w)
		cw.Write([]string{"host", "agent", "user", "owner", "system", "running", "version", "approval", "shell", "sandbox", "mcp_servers", "secrets_in_reach", "plaintext_credentials", "worst", "violations"})
		for _, row := range v.Agents {
			a := row.Agent
			var vs []string
			for _, vi := range a.Violations {
				vs = append(vs, vi.Severity+": "+vi.Message)
			}
			c := csvCell
			cw.Write([]string{c(row.Host), c(a.Name), c(a.User), c(row.OwnerLabel), c(a.Owner.SystemName), fmt.Sprint(a.Running), c(a.Version),
				c(a.Capabilities.Approval), c(a.Capabilities.Shell), c(a.Capabilities.Sandbox), fmt.Sprint(len(a.MCPServers)),
				fmt.Sprint(len(a.Reach)), fmt.Sprint(len(a.Credentials)), c(row.Worst), c(strings.Join(vs, "; "))})
		}
		cw.Flush()
		return
	}
	server.WriteJSON(w, 200, v)
}

// safeCell keeps a spreadsheet from reading a cell as a formula: the
// fields come from what agents report.
func safeCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// ---------------------------------------------------------------- export

// ExportSchema names the export format (docs/agentwatch.md).
const ExportSchema = "rewrap.agentwatch.export/v1"

// Export is the inventory of AI agents for AI-security platforms and
// SIEMs: one record per agent per machine, metadata only.
type Export struct {
	Schema    string        `json:"schema"`
	Generated time.Time     `json:"generated"`
	Policy    string        `json:"policy"`
	Agents    []ExportAgent `json:"agents"`
}

// ExportAgent is one agent in the export.
type ExportAgent struct {
	Host         string          `json:"host"`
	OS           string          `json:"os"`
	Seen         string          `json:"seen"`
	Family       string          `json:"family"`
	Name         string          `json:"name"`
	Vendor       string          `json:"vendor"`
	Version      string          `json:"version,omitempty"`
	User         string          `json:"user"`
	Owner        aw.Owner        `json:"owner"`
	Running      bool            `json:"running"`
	Capabilities aw.Capabilities `json:"capabilities"`
	MCPServers   []ExportMCP     `json:"mcp_servers"`
	Reach        []aw.Reach      `json:"secrets_in_reach"`
	Credentials  []aw.Credential `json:"plaintext_credentials"`
	Touched      int             `json:"secrets_touched"`
	Violations   []aw.Violation  `json:"violations"`
}

// ExportMCP is one MCP server in the export.
type ExportMCP struct {
	Name      string `json:"name"`
	Transport string `json:"transport"`
	Command   string `json:"command,omitempty"`
	Host      string `json:"host,omitempty"`
	Scope     string `json:"scope,omitempty"`
}

func (x *Extension) export(w http.ResponseWriter, _ *http.Request, p *api.Principal) {
	v, err := x.build()
	if err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	e := Export{Schema: ExportSchema, Generated: x.Now().UTC(), Policy: v.Policy, Agents: []ExportAgent{}}
	osOf := map[string]string{}
	for _, m := range v.Machines {
		osOf[m.ID] = m.Report.OS
	}
	for _, row := range v.Agents {
		a := row.Agent
		ea := ExportAgent{Host: row.Host, OS: osOf[row.ReportID], Seen: row.Received, Family: a.Family, Name: a.Name, Vendor: a.Vendor,
			Version: a.Version, User: a.User, Owner: a.Owner, Running: a.Running, Capabilities: a.Capabilities,
			MCPServers: []ExportMCP{}, Reach: a.Reach, Credentials: a.Credentials, Touched: len(a.Evidence), Violations: a.Violations}
		for _, s := range a.MCPServers {
			ea.MCPServers = append(ea.MCPServers, ExportMCP{Name: s.Name, Transport: s.Transport, Command: s.Command, Host: s.Host, Scope: s.Scope})
		}
		if ea.Reach == nil {
			ea.Reach = []aw.Reach{}
		}
		if ea.Credentials == nil {
			ea.Credentials = []aw.Credential{}
		}
		if ea.Violations == nil {
			ea.Violations = []aw.Violation{}
		}
		e.Agents = append(e.Agents, ea)
	}
	x.s.AuditRead(p, "agentwatch.export", fmt.Sprintf("%d agents", len(e.Agents)))
	w.Header().Set("Content-Disposition", `attachment; filename="ai-agents.json"`)
	server.WriteJSON(w, 200, e)
}

// ---------------------------------------------------------------- tickets

// TicketRun is what a ticket sync did.
type TicketRun struct {
	DryRun  bool             `json:"dry_run"`
	Actions []tickets.Action `json:"actions"`
	Error   string           `json:"error,omitempty"`
}

// ticketMin is the least severe violation a ticket lists.
const ticketMin = "medium"

func (x *Extension) ticketsSync(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	apply := r.URL.Query().Get("apply") == "true"
	if apply && api.RoleRank(p.Role) < api.RoleRank(api.RoleAdmin) {
		server.WriteError(w, 403, "filing tickets requires role admin; operators can preview")
		return
	}
	if x.Tracker == nil {
		server.WriteError(w, 409, "no ticket system configured")
		return
	}
	tr, err := x.Tracker()
	if err != nil {
		server.WriteError(w, 409, err.Error())
		return
	}
	unlock, ok := x.s.ClusterLock("agentwatch-tickets", 2*time.Minute)
	if !ok {
		server.WriteError(w, 409, "another server is filing AI agent tickets; try again in a few minutes")
		return
	}
	defer unlock()
	v, err := x.build()
	if err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	st := map[string]string{} // key: digest last written
	if s, _ := x.s.Setting(ticketStateKey); s != "" {
		json.Unmarshal([]byte(s), &st)
	}
	run := TicketRun{DryRun: !apply, Actions: []tickets.Action{}}
	run.Actions, err = x.sync(r.Context(), tr, v, st, !apply)
	if err != nil {
		run.Error = err.Error()
	}
	if apply {
		b, _ := json.Marshal(st)
		x.s.SetSetting(ticketStateKey, string(b))
		counts := map[string]int{}
		for _, a := range run.Actions {
			counts[a.Kind]++
		}
		cb, _ := json.Marshal(counts)
		x.s.Audit(api.Actor(p), "agentwatch.tickets", tr.Name(), string(cb))
	}
	server.WriteJSON(w, 200, run)
}

// sync keeps one ticket per owner listing their agents' violations at
// medium or above, and closes it when none remain.
func (x *Extension) sync(ctx context.Context, tr tickets.Tracker, v *View, st map[string]string, dry bool) ([]tickets.Action, error) {
	type group struct {
		owner, team string
		lines       []string
		worst       string
	}
	groups := map[string]*group{}
	for _, row := range v.Agents {
		for _, vi := range row.Agent.Violations {
			if !aw.SeverityAtLeast(vi.Severity, ticketMin) {
				continue
			}
			g := groups[row.OwnerLabel]
			if g == nil {
				g = &group{owner: row.OwnerLabel, team: row.Agent.Owner.Team}
				groups[row.OwnerLabel] = g
			}
			g.lines = append(g.lines, fmt.Sprintf("[%s] %s on %s (account %s): %s", strings.ToUpper(vi.Severity), row.Agent.Name, row.Host, row.Agent.User, vi.Message))
			if g.worst == "" || aw.SeverityAtLeast(vi.Severity, g.worst) {
				g.worst = vi.Severity
			}
		}
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var actions []tickets.Action
	seen := map[string]bool{}
	for _, k := range keys {
		g := groups[k]
		sort.Strings(g.lines)
		key := "rewrap-agentwatch:" + strings.ToLower(g.owner)
		seen[key] = true
		digest := fmt.Sprintf("%x", hash(strings.Join(g.lines, "\n")))
		prio := map[string]int{"critical": 1, "high": 2, "medium": 3}[g.worst]
		owner := g.owner
		if owner == "unowned" {
			owner = ""
		}
		c := tickets.Content{Key: key, Owner: owner, Team: g.team, Priority: prio, Digest: digest,
			Summary: fmt.Sprintf("AI agents: %d policy violation(s) for %s", len(g.lines), g.owner),
			Body: "Rewrap found AI agents that break the organization's policy (" + v.Policy + "). " +
				"Change the agent's settings or remove it; this ticket closes itself when the next report shows none.\n\n" + strings.Join(g.lines, "\n")}
		a := tickets.Action{Key: key, System: g.owner, Summary: c.Summary}
		t, err := tr.Find(ctx, key)
		if err != nil {
			return actions, err
		}
		switch {
		case t != nil && t.Open && (st[key] == digest || t.Digest == digest):
			a.Kind, a.Reason, a.Ticket, a.URL = "unchanged", "same violations as last time", t.Ref, t.URL
		case t != nil && t.Open:
			a.Kind, a.Reason, a.Ticket, a.URL = "update", fmt.Sprintf("violations changed: now %d", len(g.lines)), t.Ref, t.URL
			if !dry {
				err = tr.Update(ctx, t, c, fmt.Sprintf("Rewrap: AI agent violations changed: %d now.", len(g.lines)))
			}
		default:
			a.Kind, a.Reason = "create", fmt.Sprintf("%d violation(s)", len(g.lines))
			if !dry {
				var nt *tickets.Ticket
				if nt, err = tr.Create(ctx, c); err == nil {
					a.Ticket, a.URL = nt.Ref, nt.URL
				}
			}
		}
		if err != nil {
			a.Error = err.Error()
		} else if !dry {
			st[key] = digest
		}
		actions = append(actions, a)
	}
	// Owners with a ticket but no violations left: close it.
	for key := range st {
		if seen[key] {
			continue
		}
		a := tickets.Action{Key: key, System: strings.TrimPrefix(key, "rewrap-agentwatch:"), Kind: "close", Reason: "no violations left"}
		t, err := tr.Find(ctx, key)
		if err == nil && t != nil && t.Open {
			a.Ticket, a.URL = t.Ref, t.URL
			if !dry {
				err = tr.Close(ctx, t, "Rewrap: resolved automatically. The latest AI agent reports show no violations for this owner.")
			}
		}
		if err != nil {
			a.Error = err.Error()
		} else if !dry {
			delete(st, key)
		}
		actions = append(actions, a)
	}
	return actions, nil
}

func hash(s string) uint64 {
	var h uint64 = 14695981039346656037
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	return h
}

// ---------------------------------------------------------------- custom families

// getFamilies returns the custom agent families every rewrap-agent adds to
// the built-in ones (a families file, docs/agentwatch.md).
// getProtected gives agents the central policy's protected paths, so their
// logs record any file an agent touches there, not only keys. The rest of
// the policy stays on the server.
func (x *Extension) getProtected(w http.ResponseWriter, _ *http.Request, _ *api.Principal) {
	pol, err := x.policy()
	if err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	paths := pol.ProtectedPaths
	if paths == nil {
		paths = []string{}
	}
	server.WriteJSON(w, 200, map[string]any{"protected_paths": paths})
}

func (x *Extension) getFamilies(w http.ResponseWriter, _ *http.Request, _ *api.Principal) {
	v, err := x.s.Setting(familiesKey)
	if err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	if v == "" {
		v = `{"families":[]}`
	}
	w.Header().Set("Content-Type", "application/json")
	io.WriteString(w, v)
}

func (x *Extension) putFamilies(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		server.WriteError(w, 400, err.Error())
		return
	}
	fams, err := aw.ParseFamilies(b)
	if err != nil {
		server.WriteError(w, 400, "families: "+err.Error())
		return
	}
	var ff aw.FamilyFile
	json.Unmarshal(b, &ff)
	norm, _ := json.Marshal(ff)
	if err := x.s.SetSetting(familiesKey, string(norm)); err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	ids := make([]string, 0, len(fams))
	for _, f := range fams {
		ids = append(ids, f.ID)
	}
	x.s.Audit(api.Actor(p), "agentwatch.families.update", "", strings.Join(ids, ", "))
	server.WriteJSON(w, 200, ff)
}

// enforce returns, from the central policy's protected paths, the settings
// an agent family enforces itself (?family=claude-code), for MDM or
// configuration management to deploy; ?format=file returns the file alone.
func (x *Extension) enforce(w http.ResponseWriter, r *http.Request, _ *api.Principal) {
	pol, err := x.policy()
	if err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	fam := r.URL.Query().Get("family")
	if fam == "" {
		var all []*aw.Enforcement
		for _, f := range aw.EnforceFamilies {
			en, err := aw.Enforce(pol, f)
			if err != nil {
				server.WriteError(w, 409, err.Error())
				return
			}
			all = append(all, en)
		}
		server.WriteJSON(w, 200, all)
		return
	}
	en, err := aw.Enforce(pol, fam)
	if err != nil {
		server.WriteError(w, 409, err.Error())
		return
	}
	if r.URL.Query().Get("format") == "file" {
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename=%q`, en.File))
		io.WriteString(w, en.Content)
		return
	}
	server.WriteJSON(w, 200, en)
}

// csvCell keeps a spreadsheet from reading a value as a formula: reports
// are written by the machines that upload them.
func csvCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}
