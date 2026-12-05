// Package planning adds migration planning to rewrap-server: systems with
// owners and target dates, documented exceptions, a prioritized plan built
// from the latest scans, a trend from scan history, and a board report.
//
// SPDX-License-Identifier: AGPL-3.0-only (see ee/LICENSE).
package planning

import (
	"encoding/json"
	"io"
	"net/http"
	"sort"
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
}

// Name implements server.Extension.
func (*Extension) Name() string { return "planning" }

// Register implements server.Extension.
func (x *Extension) Register(s *server.Server) error {
	x.s = s
	if x.Now == nil {
		x.Now = time.Now
	}
	s.Route("GET /api/v1/ee/plan", api.RoleViewer, x.plan)
	s.Route("GET /api/v1/ee/plan/config", api.RoleViewer, x.getConfig)
	s.Route("PUT /api/v1/ee/plan/config", api.RoleAdmin, x.putConfig)
	s.Route("POST /api/v1/ee/plan/cbom", api.RoleOperator, x.importCBOM)
	return nil
}

func (x *Extension) config() (*plan.Config, error) {
	v, err := x.s.Setting(settingKey)
	if err != nil || v == "" {
		return &plan.Config{Systems: []plan.System{}}, err
	}
	return plan.ParseConfig([]byte(v))
}

func (x *Extension) getConfig(w http.ResponseWriter, _ *http.Request, _ *api.Principal) {
	c, err := x.config()
	if err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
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
	norm, _ := json.Marshal(c)
	if err := x.s.SetSetting(settingKey, string(norm)); err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	x.s.Audit(api.Actor(p), "plan.config.update", "", summary(c))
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
	res, err := cbom.Read(http.MaxBytesReader(w, r.Body, 64<<20), cbom.ReadOptions{Vendor: vendor})
	if err != nil {
		server.WriteError(w, 400, err.Error())
		return
	}
	id, err := x.s.ImportScan(p.Name, res)
	if err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	server.WriteJSON(w, 201, map[string]any{"id": id, "findings": len(res.Findings), "quantum_vulnerable": res.Summary.QuantumVulnerable})
}

func summary(c *plan.Config) string {
	b, _ := json.Marshal(map[string]int{"systems": len(c.Systems), "exceptions": len(c.Exceptions), "vendors": len(c.Vendors)})
	return string(b)
}

func (x *Extension) plan(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	c, err := x.config()
	if err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	results, _, err := x.s.LatestResults()
	if err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	pl := plan.Build(results, c.Systems, c.Exceptions, x.Now(), c.Vendors...)
	pl.Organization = c.Organization
	if pl.Trend, err = x.trend(); err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	switch r.URL.Query().Get("format") {
	case "html":
		x.s.AuditRead(p, "plan.board", "")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		plan.Board(w, pl, plan.BoardOptions{})
	case "csv":
		x.s.AuditRead(p, "plan.export", "csv")
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="rewrap-plan.csv"`)
		plan.CSV(w, pl)
	default:
		server.WriteJSON(w, 200, pl)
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
