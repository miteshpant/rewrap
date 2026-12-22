// SPDX-License-Identifier: FSL-1.1-ALv2

package planning

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/agility"
	"github.com/miteshpant/rewrap/server"
	"github.com/miteshpant/rewrap/server/api"
)

// The crypto-agility drill on the server: the same tabletop engine as
// `rewrap drill`, run on the latest scans and the planning file. Saved
// runs make the agility score's trend.

const (
	drillSettingsKey = "drill_settings"
	drillRunsKey     = "drill_runs"
	maxDrillRuns     = 500
)

// DrillRun is the summary of one saved drill, for the trend.
type DrillRun struct {
	Time       time.Time         `json:"time"`
	By         string            `json:"by"`
	Scenario   string            `json:"scenario"`
	Params     map[string]string `json:"params,omitempty"`
	Score      int               `json:"score"`
	Affected   int               `json:"affected"`
	Systems    int               `json:"systems"`
	Median     float64           `json:"median_days"`
	P90        float64           `json:"p90_days"`
	Slowest    float64           `json:"slowest_days"`
	Unknown    int               `json:"unknown_findings"`
	WindowDays int               `json:"window_days"`
}

func (x *Extension) registerDrill(s *server.Server) {
	s.Route("GET /api/v1/ee/drill/scenarios", api.RoleViewer, x.drillScenarios)
	s.RouteScoped("GET /api/v1/ee/drill", api.RoleViewer, x.drill)
	s.Route("POST /api/v1/ee/drill/runs", api.RoleOperator, x.saveDrill)
	s.Route("GET /api/v1/ee/drill/runs", api.RoleViewer, x.drillRuns)
	s.Route("GET /api/v1/ee/drill/settings", api.RoleViewer, x.drillSettings)
	s.Route("PUT /api/v1/ee/drill/settings", api.RoleAdmin, x.putDrillSettings)
}

func (x *Extension) drillScenarios(w http.ResponseWriter, _ *http.Request, _ *api.Principal) {
	server.WriteJSON(w, 200, agility.Builtins())
}

func (x *Extension) storedDrillSettings() (agility.Settings, error) {
	v, err := x.s.Setting(drillSettingsKey)
	if err != nil || v == "" {
		return agility.Settings{}, err
	}
	return agility.ParseSettings([]byte(v))
}

func (x *Extension) drillSettings(w http.ResponseWriter, _ *http.Request, _ *api.Principal) {
	s, err := x.storedDrillSettings()
	if err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	server.WriteJSON(w, 200, s)
}

func (x *Extension) putDrillSettings(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		server.WriteError(w, 400, err.Error())
		return
	}
	s, err := agility.ParseSettings(b)
	if err != nil {
		server.WriteError(w, 400, err.Error())
		return
	}
	norm, _ := json.Marshal(s)
	if err := x.s.SetSetting(drillSettingsKey, string(norm)); err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	x.s.Audit(api.Actor(p), "drill.settings.update", "", string(norm))
	server.WriteJSON(w, 200, s)
}

// runDrill runs a scenario from the request (?scenario=ID&param.NAME=value)
// on the latest scans the principal may see.
func (x *Extension) runDrill(r *http.Request, p *api.Principal) (*agility.Report, int, error) {
	q := r.URL.Query()
	id := q.Get("scenario")
	if id == "" {
		id = "quantum"
	}
	sc, ok := agility.Builtin(id)
	if !ok {
		return nil, 400, fmt.Errorf("unknown scenario %q (GET /api/v1/ee/drill/scenarios lists them)", id)
	}
	params := map[string]string{}
	for k, v := range q {
		if name, ok := strings.CutPrefix(k, "param."); ok && len(v) > 0 && strings.TrimSpace(v[0]) != "" {
			params[name] = v[0]
		}
	}
	if len(params) == 0 {
		params = nil
	}
	c, err := x.config()
	if err != nil {
		return nil, 500, err
	}
	m, c := x.scopeFor(p, c)
	settings, err := x.storedDrillSettings()
	if err != nil {
		return nil, 500, err
	}
	var rep *agility.Report
	var rerr error
	code := 400
	x.s.Heavy(func() {
		l, err := x.s.Latest()
		if err != nil {
			rerr, code = err, 500
			return
		}
		rep, rerr = agility.Run(inScope(l.Results(), m), c, sc, agility.Options{Params: params, Settings: settings, Now: x.Now()})
		if rerr == nil && l.Err != nil {
			rerr, code = l.Err, 500
		}
	})
	return rep, code, rerr
}

// drill runs a scenario: JSON by default, ?format=html for the page to
// share or print, ?format=csv for the work items.
func (x *Extension) drill(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	rep, code, err := x.runDrill(r, p)
	if err != nil {
		server.WriteError(w, code, err.Error())
		return
	}
	x.s.AuditRead(p, "drill.read", rep.Scenario.ID)
	switch r.URL.Query().Get("format") {
	case "html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		rep.WriteHTML(w)
	case "csv":
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="rewrap-drill-`+rep.Scenario.ID+`.csv"`)
		rep.WriteCSV(w)
	default:
		server.WriteJSON(w, 200, rep)
	}
}

// saveDrill runs a scenario on the whole organization and keeps its
// summary for the trend.
func (x *Extension) saveDrill(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	if c, err := x.config(); err == nil {
		if m, _ := x.scopeFor(p, c); m != nil {
			server.WriteError(w, 403, "saved drills cover the whole organization: not available to people whose access is limited to some applications")
			return
		}
	}
	rep, code, err := x.runDrill(r, p)
	if err != nil {
		server.WriteError(w, code, err.Error())
		return
	}
	run := DrillRun{Time: rep.Generated, By: api.Actor(p), Scenario: rep.Scenario.ID, Params: rep.Params, Score: rep.Score,
		Affected: rep.Affected, Systems: len(rep.Systems), Median: rep.Median, P90: rep.P90, Slowest: rep.Slowest,
		Unknown: rep.Unknown, WindowDays: rep.WindowDays}
	runs, err := x.loadDrillRuns()
	if err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	runs = append(runs, run)
	if len(runs) > maxDrillRuns {
		runs = runs[len(runs)-maxDrillRuns:]
	}
	b, _ := json.Marshal(runs)
	if err := x.s.SetSetting(drillRunsKey, string(b)); err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	x.s.Audit(api.Actor(p), "drill.run", rep.Scenario.ID, fmt.Sprintf("score=%d affected=%d systems=%d", rep.Score, rep.Affected, len(rep.Systems)))
	server.WriteJSON(w, 200, rep)
}

func (x *Extension) loadDrillRuns() ([]DrillRun, error) {
	v, err := x.s.Setting(drillRunsKey)
	if err != nil || v == "" {
		return nil, err
	}
	var runs []DrillRun
	return runs, json.Unmarshal([]byte(v), &runs)
}

// drillRuns lists saved drills, oldest first; ?scenario= keeps one.
func (x *Extension) drillRuns(w http.ResponseWriter, r *http.Request, _ *api.Principal) {
	runs, err := x.loadDrillRuns()
	if err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	if id := r.URL.Query().Get("scenario"); id != "" {
		kept := runs[:0]
		for _, run := range runs {
			if run.Scenario == id {
				kept = append(kept, run)
			}
		}
		runs = kept
	}
	sort.SliceStable(runs, func(i, j int) bool { return runs[i].Time.Before(runs[j].Time) })
	if runs == nil {
		runs = []DrillRun{}
	}
	server.WriteJSON(w, 200, runs)
}
