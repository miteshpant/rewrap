// Package planning adds migration planning to rewrap-server: systems with
// owners and target dates, documented exceptions, a prioritized plan built
// from the latest scans, a trend from scan history, and a board report.
//
// SPDX-License-Identifier: FSL-1.1-ALv2
package planning

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miteshpant/rewrap/pkg/cbom"
	"github.com/miteshpant/rewrap/pkg/plan"
	"github.com/miteshpant/rewrap/server"
	"github.com/miteshpant/rewrap/server/api"
)

const settingKey = "plan_config"

// Extension implements server.Extension.
type Extension struct {
	s   *server.Server
	Now func() time.Time // for tests
	// Tickets connects the plan to Jira or ServiceNow (optional).
	Tickets *TicketsConfig

	tallyMu sync.Mutex
	tallies map[string]*tally // trend contributions, by scan, configuration and exceptions
	// syncMu runs one ticket sync at a time for this organization; each
	// tenant of a multi-tenant server has its own (review SRV-13).
	syncMu sync.Mutex
}

// Name implements server.Extension.
func (*Extension) Name() string { return "planning" }

// Register implements server.Extension.
func (x *Extension) Register(s *server.Server) error {
	x.s = s
	if x.Now == nil {
		x.Now = time.Now
	}
	s.SetScopeResolver(x.resolveScope)
	s.RouteScoped("GET /api/v1/ee/plan", api.RoleViewer, x.plan)
	s.RouteScoped("GET /api/v1/ee/plan/config", api.RoleViewer, x.getConfig)
	s.Route("PUT /api/v1/ee/plan/config", api.RoleAdmin, x.putConfig)
	s.Route("POST /api/v1/ee/plan/cbom", api.RoleOperator, x.importCBOM)
	s.Route("POST /api/v1/ee/plan/owners", api.RoleAdmin, x.importOwners)
	s.RouteScoped("GET /api/v1/ee/trends", api.RoleViewer, x.trends)
	s.RouteScoped("GET /api/v1/ee/traffic/applications", api.RoleViewer, x.trafficApps)
	s.Route("GET /api/v1/ee/tickets", api.RoleViewer, x.ticketsStatus)
	s.Route("POST /api/v1/ee/tickets/sync", api.RoleOperator, x.ticketsSync)
	s.Route("GET /api/v1/ee/tickets/settings", api.RoleAdmin, x.ticketsSettings)
	s.Route("PUT /api/v1/ee/tickets/settings", api.RoleAdmin, x.putTicketsSettings)
	s.Route("DELETE /api/v1/ee/tickets/settings", api.RoleAdmin, x.deleteTicketsSettings)
	s.Route("POST /api/v1/ee/tickets/test", api.RoleAdmin, x.testTickets)
	x.registerDrill(s)
	s.OnRefresh(func() {
		if c, err := x.config(); err == nil {
			x.planView(c, x.Now(), nil)
		}
		x.s.Heavy(func() { x.BuildTrends(90) })
	})
	return x.autoSync()
}

func (x *Extension) config() (*plan.Config, error) {
	v, err := x.s.Setting(settingKey)
	if err != nil || v == "" {
		return &plan.Config{Systems: []plan.System{}}, err
	}
	// Saved by an earlier version: broad patterns now refused are left
	// out rather than failing every planning page.
	c, _, err := plan.LoadConfig([]byte(v))
	return c, err
}

// orgName is the organization's name on every page and report: the
// planning file's "organization", or, when it names none, the one given in
// the setup guide. The Plan page already chose it this way; the drill read
// the planning file only, so with no name there the two pages disagreed
// (review UI-5).
func (x *Extension) orgName(c *plan.Config) string {
	if strings.TrimSpace(c.Organization) != "" {
		return c.Organization
	}
	v, _ := x.s.Setting("org_name") // named in the setup guide
	return v
}

func (x *Extension) getConfig(w http.ResponseWriter, _ *http.Request, p *api.Principal) {
	c, err := x.config()
	if err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	_, c = x.scopeFor(p, c) // a scoped person sees their systems only
	server.WriteJSON(w, 200, c)
}

func (x *Extension) putConfig(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	b, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		server.WriteError(w, 400, err.Error())
		return
	}
	c, err := plan.ParseConfig(b)
	if err != nil {
		server.WriteError(w, 400, err.Error())
		return
	}
	before, _ := x.config()
	norm, _ := json.Marshal(c)
	if err := x.s.SetSetting(settingKey, string(norm)); err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	// The audit entry says what changed, not only how many there are now:
	// an exception added or extended hides findings.
	x.s.Audit(api.Actor(p), "plan.config.update", "", summaryWithChanges(c, plan.DiffConfig(before, c)))
	server.WriteJSON(w, 200, c)
}

// importCBOM stores a supplier's CycloneDX CBOM as a scan, so its findings
// join the inventory and the plan (attributed with ?vendor=<id>).
func (x *Extension) importCBOM(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	vendor := r.URL.Query().Get("vendor")
	if vendor == "" {
		server.WriteError(w, 400, "vendor is required (?vendor=<id from the planning file>)")
		return
	}
	// A vendor the planning file does not know yet is accepted (the CBOM can
	// come before the vendor is written down), but the answer says so, so
	// the findings are not attributed to nobody silently.
	c, err := x.config()
	if err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	known := false
	var ids []string
	for _, v := range c.Vendors {
		known = known || v.ID == vendor
		ids = append(ids, v.ID)
	}
	var warnings []string
	if !known {
		warnings = append(warnings, fmt.Sprintf("vendor %q is not in the planning file yet (vendors: %s): add it so these findings are tracked to a supplier", vendor, strings.Join(ids, ", ")))
	}
	res, err := cbom.Read(http.MaxBytesReader(w, r.Body, 64<<20), cbom.ReadOptions{Vendor: vendor})
	if err != nil {
		server.WriteError(w, 400, err.Error())
		return
	}
	id, err := x.s.ImportScan(api.Actor(p), res)
	if err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	out := map[string]any{"id": id, "findings": len(res.Findings), "quantum_vulnerable": res.Summary.QuantumVulnerable}
	if len(warnings) > 0 {
		out["warnings"] = warnings
	}
	server.WriteJSON(w, 201, out)
}

// importOwners reads a CMDB or spreadsheet export (CSV or ServiceNow JSON)
// and merges its applications, owners and assets into the plan's systems,
// so findings are assigned automatically. ?source= names the import (a
// later import of the same source replaces it); ?app=, ?owner=, ?team= and
// ?assets= (comma-separated) name columns when the defaults don't fit.
func (x *Extension) importOwners(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 32<<20))
	if err != nil {
		server.WriteError(w, 400, "the file is too large (32 MiB at most)")
		return
	}
	q := r.URL.Query()
	source := strings.TrimSpace(q.Get("source"))
	if source == "" {
		source = "cmdb"
	}
	if len(source) > 100 {
		server.WriteError(w, 400, "source must be at most 100 characters")
		return
	}
	o := plan.ImportOptions{AppColumn: q.Get("app"), OwnerColumn: q.Get("owner"), TeamColumn: q.Get("team"), Source: "import: " + source}
	if a := strings.TrimSpace(q.Get("assets")); a != "" {
		o.AssetColumns = strings.Split(a, ",")
	}
	im, err := plan.Import(b, o)
	if err != nil {
		server.WriteError(w, 400, err.Error())
		return
	}
	c, err := x.config()
	if err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	merged, mr := plan.MergeReport(c, im.Systems, o.Source)
	added, updated, removed := mr.Added, mr.Updated, mr.Removed
	im.Warnings = append(im.Warnings, mr.Warnings...)
	if err := merged.Validate(); err != nil {
		server.WriteError(w, 400, err.Error())
		return
	}
	norm, _ := json.Marshal(merged)
	if err := x.s.SetSetting(settingKey, string(norm)); err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	x.s.Audit(api.Actor(p), "plan.owners.import", o.Source, fmt.Sprintf(`{"rows":%d,"added":%d,"updated":%d,"removed":%d}`, im.Rows, added, updated, removed))
	var pl *plan.Plan
	var lerr error
	x.s.Heavy(func() {
		l, err := x.s.Latest()
		if err != nil {
			lerr = err
			return
		}
		pl = plan.BuildSeq(l.Results(), merged.Systems, merged.Exceptions, x.Now(), plan.BuildOptions{MaxItems: 1}, merged.Vendors...)
		lerr = l.Err
	})
	if lerr != nil {
		server.WriteError(w, 500, lerr.Error())
		return
	}
	server.WriteJSON(w, 200, map[string]any{
		"source": o.Source, "rows": im.Rows, "skipped": im.Skipped, "retired": im.Retired, "assets": im.Assets, "columns": im.Columns,
		"warnings": im.Warnings, "added": added, "updated": updated, "removed": removed,
		"systems": len(im.Systems), "totals": pl.Totals, "unowned": pl.Unowned,
	})
}

// summaryWithChanges counts what the configuration holds and lists what
// changed.
func summaryWithChanges(c *plan.Config, changes []string) string {
	b, _ := json.Marshal(struct {
		Systems    int      `json:"systems"`
		Exceptions int      `json:"exceptions"`
		Vendors    int      `json:"vendors"`
		Changes    []string `json:"changes"`
	}{len(c.Systems), len(c.Exceptions), len(c.Vendors), changes})
	return string(b)
}

// Limits on the plan's item list. Every finding is still counted.
const (
	// PlanItems is how many items the plan's JSON lists, highest priority
	// first (the web UI shows the top risks only).
	PlanItems = 5000
	// CSVItems is how many items the CSV export lists.
	CSVItems = 100_000
)

// configKey identifies a plan configuration and the day, for the caches of
// views computed from it.
func configKey(c *plan.Config, now time.Time) string {
	b, _ := json.Marshal(c)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:8]) + now.UTC().Format("2006-01-02")
}

// asOf tells clients when a cached view was computed, and whether a newer
// one is being computed.
func asOf(w http.ResponseWriter, at time.Time, stale bool) {
	w.Header().Set("X-Rewrap-As-Of", at.UTC().Format(time.RFC3339))
	if stale {
		w.Header().Set("X-Rewrap-Stale", "true")
	}
}

func (x *Extension) plan(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	c, err := x.config()
	if err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	now := x.Now()
	m, c := x.scopeFor(p, c)
	key := configKey(c, now)
	if m != nil {
		key += "|scope|" + m.Key()
	}
	format := r.URL.Query().Get("format")
	switch format {
	case "federal", "federal-plan", "federal-plan-summary", "federal-summary":
		if m != nil {
			server.WriteError(w, 403, "federal reports cover the whole organization: not available to people whose access is limited to some applications")
			return
		}
		x.federal(w, p, c, key, format)
		return
	case "csv":
		// Not cached: an export reads the inventory as it is now.
		x.s.AuditRead(p, "plan.export", "csv")
		var pl *plan.Plan
		var lerr error
		x.s.Heavy(func() {
			l, err := x.s.Latest()
			if err != nil {
				lerr = err
				return
			}
			pl = plan.BuildSeq(inScope(l.Results(), m), c.Systems, c.Exceptions, now, plan.BuildOptions{MaxItems: CSVItems}, c.Vendors...)
			lerr = l.Err
		})
		if lerr != nil {
			server.WriteError(w, 500, lerr.Error())
			return
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="rewrap-plan.csv"`)
		w.Header().Set("X-Rewrap-Items-Total", fmt.Sprint(pl.ItemsTotal))
		plan.CSV(w, pl)
		return
	}
	v, at, stale, err := x.planView(c, now, m)
	if err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	pl := *v.(*plan.Plan) // a copy: the cached plan is shared
	pl.Organization = x.orgName(c)
	if m != nil {
		pl.Trend = nil // the organization's trend: see /api/v1/ee/trends for theirs
	} else if pl.Trend, err = x.trend(); err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	pl.Traffic = x.trafficSummary(p, c)
	asOf(w, at, stale)
	if format == "html" {
		x.s.AuditRead(p, "plan.board", "")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		plan.Board(w, &pl, plan.BoardOptions{})
		return
	}
	server.WriteJSON(w, 200, &pl)
}

// planView is the migration plan, cached per inventory and configuration.
func (x *Extension) planView(c *plan.Config, now time.Time, m *plan.ScopeMatcher) (any, time.Time, bool, error) {
	name := "plan"
	if m != nil {
		name += "|scope|" + m.Key()
	}
	return x.s.Analyze(name, configKey(c, now), func(l *server.Latest) (any, error) {
		return plan.BuildSeq(inScope(l.Results(), m), c.Systems, c.Exceptions, now, plan.BuildOptions{MaxItems: PlanItems}, c.Vendors...), nil
	})
}

// federal serves the federal inventory and migration plan, and their
// summaries. Both group findings by system and algorithm, so they stay
// small however many findings there are.
func (x *Extension) federal(w http.ResponseWriter, p *api.Principal, c *plan.Config, key, format string) {
	type fed struct {
		inv    []plan.FederalRow
		invSum plan.FederalSummary
		mig    []plan.MigrationRow
		migSum plan.MigrationSummary
	}
	now := x.Now()
	v, at, stale, err := x.s.Analyze("federal", key, func(l *server.Latest) (any, error) {
		var f fed
		f.inv, f.invSum = plan.FederalInventorySeq(l.Results(), c.Systems, c.Exceptions, c.Vendors)
		if l.Err == nil {
			f.mig, f.migSum = plan.FederalMigrationPlanSeq(l.Results(), c.Systems, c.Vendors, now)
		}
		return &f, nil
	})
	if err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	f := v.(*fed)
	asOf(w, at, stale)
	switch format {
	case "federal":
		x.s.AuditRead(p, "plan.export", "federal")
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="quantum-vulnerable-inventory.csv"`)
		plan.WriteFederalCSV(w, f.inv)
	case "federal-plan":
		x.s.AuditRead(p, "plan.export", "federal-plan")
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="pqc-migration-plan.csv"`)
		plan.WriteMigrationCSV(w, f.mig)
	case "federal-plan-summary":
		server.WriteJSON(w, 200, map[string]any{"summary": f.migSum, "text": f.migSum.String(), "preview": f.mig[:min(len(f.mig), 10)]})
	case "federal-summary":
		server.WriteJSON(w, 200, map[string]any{"summary": f.invSum, "text": f.invSum.String(), "preview": f.inv[:min(len(f.inv), 10)]})
	}
}

// trend replays the scan history: for each day, the quantum-vulnerable
// findings of the latest scan of every source known by then.
func (x *Extension) trend() ([]plan.TrendPoint, error) {
	since := x.Now().UTC().AddDate(0, 0, -365).Format(time.RFC3339)
	rows, err := x.s.DB().Query(`SELECT agent_id, location, finished, COALESCE(qv, 0) FROM scans WHERE finished >= ? ORDER BY finished`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	latest := map[string]int{}
	byDay := map[string]int{}
	for rows.Next() {
		var agent, loc, finished string
		var qv int
		if err := rows.Scan(&agent, &loc, &finished, &qv); err != nil {
			return nil, err
		}
		latest[agent+"\x00"+loc] = qv
		total := 0
		for _, n := range latest {
			total += n
		}
		if len(finished) >= 10 {
			byDay[finished[:10]] = total
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]plan.TrendPoint, 0, len(byDay))
	for d, n := range byDay {
		out = append(out, plan.TrendPoint{Date: d, AtRisk: n})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Date < out[j].Date })
	return out, nil
}

// trafficSummary is what traffic logs say about the principal's services,
// grouped by application; nil when no traffic log has been read.
func (x *Extension) trafficSummary(p *api.Principal, c *plan.Config) *plan.TrafficSummary {
	sc, err := x.s.ScoperFor(p)
	if err != nil {
		return nil
	}
	t, err := x.s.Traffic(sc)
	if err != nil || t.Sources == 0 {
		return nil
	}
	return plan.TrafficByApplication(t.Coverage, c.Systems, c.TrafficMinShare)
}

// trafficApps is GET /api/v1/ee/traffic/applications: the post-quantum
// share of real connections per application, lowest first.
func (x *Extension) trafficApps(w http.ResponseWriter, _ *http.Request, p *api.Principal) {
	c, err := x.config()
	if err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	_, c = x.scopeFor(p, c)
	sum := x.trafficSummary(p, c)
	if sum == nil {
		sum = &plan.TrafficSummary{Applications: []plan.AppTraffic{}}
	}
	server.WriteJSON(w, 200, sum)
}
