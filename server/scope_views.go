// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/server/api"
)

// What a scoped person sees is computed from the findings in their scope:
// a source appears when it has at least one, and its counts are of those
// findings only. Counts from the rest of a source are never shown.

// scopedView is a scope's share of the inventory, cached per inventory.
type scopedView struct {
	overview api.Overview
	sources  map[string]api.ScanSummary // agent \x00 location → newest scan, counted over the scope
}

func sourceKey(agent, loc string) string { return agent + "\x00" + loc }

// FilterResult keeps the findings in scope and recounts the result from
// them, as a scan of only those findings would read.
func FilterResult(res *scan.Result, sc Scoper) *scan.Result {
	out := *res
	out.Findings = nil
	for _, f := range res.Findings {
		if sc.Finding(f.Location, res.Host) {
			out.Findings = append(out.Findings, f)
		}
	}
	out.Summary = scan.Summary{ByRisk: map[string]int{}, ByFormat: map[string]int{}, ByMigrate: map[string]int{}}
	for _, f := range out.Findings {
		out.Summary.Findings++
		out.Summary.ByRisk[f.Risk.String()]++
		out.Summary.CountTest(f, res.Source)
		out.Summary.ByFormat[f.Format]++
		out.Summary.ByMigrate[f.Migrate]++
		if f.QuantumVulnerable {
			out.Summary.QuantumVulnerable++
		}
	}
	// Objects outside the scope are not counted: only findings are known
	// to be the person's.
	out.Summary.Objects = out.Summary.Findings
	out.Score = scan.Score(out.Summary)
	if out.Assessment == scan.AssessmentNone {
		out.Score = 0
	}
	out.ErrorList = nil // errors name paths that may be outside the scope
	return &out
}

func (s *Server) scopedView(sc Scoper) (*scopedView, error) {
	v, _, _, err := s.Analyze("scope|"+sc.Key(), "", func(l *Latest) (any, error) {
		sv := &scopedView{sources: map[string]api.ScanSummary{}}
		ov := &sv.overview
		ov.ByRisk, ov.ByFormat, ov.ByMigrate = map[string]int{}, map[string]int{}, map[string]int{}
		ov.Latest, ov.Trend = []api.ScanSummary{}, []api.TrendPoint{}
		total := scan.Summary{ByRisk: ov.ByRisk}
		assessments := map[string]int{}
		i := 0
		for res := range l.Results() {
			sum := l.Sources[i]
			i++
			f := FilterResult(res, sc)
			if f.Summary.Findings == 0 {
				continue
			}
			sum.Objects, sum.Findings, sum.QuantumVulnerable = f.Summary.Objects, f.Summary.Findings, f.Summary.QuantumVulnerable
			sum.Critical, sum.High, sum.Score, sum.Errors = f.Summary.ByRisk["critical"], f.Summary.ByRisk["high"], f.Score, 0
			sv.sources[sourceKey(sum.AgentID, sum.Location)] = sum
			ov.Latest = append(ov.Latest, sum)
			assessments[sum.Assessment]++
			ov.Sources++
			ov.Objects += f.Summary.Objects
			ov.Findings += f.Summary.Findings
			ov.QuantumVulnerable += f.Summary.QuantumVulnerable
			for k, n := range f.Summary.ByRisk {
				ov.ByRisk[k] += n
			}
			total.AddTest(f.Summary.TestCode)
			for k, n := range f.Summary.ByFormat {
				ov.ByFormat[k] += n
			}
			for k, n := range f.Summary.ByMigrate {
				ov.ByMigrate[k] += n
			}
			total.Objects += f.Summary.Objects
			ov.Trend = append(ov.Trend, api.TrendPoint{Time: sum.Finished, Score: f.Score, Location: sum.Location})
		}
		switch {
		case ov.Sources == 0:
			ov.Assessment = scan.AssessmentNone
		case assessments[scan.AssessmentNone] > 0 || assessments[scan.AssessmentPartial] > 0:
			ov.Assessment, ov.Score = scan.AssessmentPartial, scan.Score(total)
		default:
			ov.Assessment, ov.Score = scan.AssessmentComplete, scan.Score(total)
		}
		if ov.Assessment != scan.AssessmentNone {
			ov.ScoreReason = scan.ScoreReason(total)
			if ov.Findings > 0 {
				ov.Progress = total.ByRisk["none"] * 100 / ov.Findings
			}
		}
		return sv, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(*scopedView), nil
}

// scopedOverview serves the overview of a scope.
func (s *Server) scopedOverview(w http.ResponseWriter, sc Scoper) {
	sv, err := s.scopedView(sc)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	ov := sv.overview
	agents, _ := s.visibleAgents(sc)
	ov.AgentsTotal = len(agents)
	for _, a := range agents {
		if a.Online {
			ov.AgentsOnline++
		}
	}
	jobs, _ := s.visibleJobs(sc, 1000)
	for _, j := range jobs {
		if j.Status == api.StatusQueued || j.Status == api.StatusRunning {
			ov.JobsActive++
		}
	}
	writeJSON(w, 200, ov)
}

// scopedInventory walks the newest findings in risk order, keeping those in
// scope, until the page is full.
func (s *Server) scopedInventory(w http.ResponseWriter, r *http.Request, sc Scoper, where []string, args []any, limit int) {
	hosts, err := s.scanHosts()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	rows, err := s.db.Query(`SELECT f.scan_id, f.location, f.data FROM findings f WHERE `+strings.Join(where, " AND ")+
		` ORDER BY f.risk DESC, f.location`, args...)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	out := []scan.Finding{}
	for rows.Next() && len(out) < limit {
		var id, loc, raw string
		var f scan.Finding
		if rows.Scan(&id, &loc, &raw) != nil || !sc.Finding(loc, hosts[id]) {
			continue
		}
		if json.Unmarshal([]byte(raw), &f) == nil {
			out = append(out, f)
		}
	}
	writeJSON(w, 200, out)
}

// scanHosts maps each newest scan to the machine that ran it.
func (s *Server) scanHosts() (map[string]string, error) {
	_, ids, err := s.latestScans()
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(ids))
	rows, err := s.db.Query(`SELECT s.id, s.host FROM scans s WHERE ` + latestCond)
	if err != nil {
		return nil, err
	}
	var missing []string
	for rows.Next() {
		var id string
		var host *string
		if rows.Scan(&id, &host) != nil {
			continue
		}
		if host == nil {
			missing = append(missing, id)
		} else {
			out[id] = *host
		}
	}
	rows.Close()
	for _, id := range missing { // stored before the host column existed
		res, err := s.loadScan(id)
		if err != nil {
			continue
		}
		out[id] = res.Host
		s.db.Exec(`UPDATE scans SET host = ? WHERE id = ?`, res.Host, id)
	}
	return out, nil
}

// visibleAgents are those with a source that reaches into the scope.
func (s *Server) visibleAgents(sc Scoper) ([]api.Agent, error) {
	as, err := s.agents()
	if err != nil || sc == nil {
		return as, err
	}
	var out []api.Agent
	for _, a := range as {
		// Show only the sources that reach into the scope: the others name
		// places that are not the person's.
		var mine []string
		for _, src := range a.Sources {
			if sc.Reaches(src, a.Hostname) {
				mine = append(mine, src)
			}
		}
		if len(mine) > 0 {
			a.Sources = mine
			out = append(out, a)
		}
	}
	return out, nil
}

// agentHost is the hostname an agent reported.
func (s *Server) agentHost(id string) string {
	var h string
	s.db.QueryRow(`SELECT COALESCE(hostname,'') FROM agents WHERE id = ?`, id).Scan(&h)
	return h
}

// visibleJobs are the newest jobs, limited to those on places reaching into
// the scope.
func (s *Server) visibleJobs(sc Scoper, limit int) ([]api.Job, error) {
	rows, err := s.db.Query(`SELECT `+jobCols+`, COALESCE(a.hostname,'') FROM jobs j LEFT JOIN agents a ON a.id = j.agent_id ORDER BY j.created DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []api.Job{}
	for rows.Next() {
		var host string
		j, err := scanJob(rowWithExtra{rows, &host})
		if err != nil {
			return nil, err
		}
		switch {
		case sc == nil || sc.Covers(j.Location, host):
			out = append(out, j)
		case sc.Reaches(j.Location, host):
			// A broader job (say, a scan of a whole server) is shown so the
			// person knows it runs, but its counts and error cover places
			// outside the scope.
			j.Counts, j.Error = nil, ""
			out = append(out, j)
		}
	}
	return out, rows.Err()
}

// rowWithExtra scans a job row followed by one more column.
type rowWithExtra struct {
	r     interface{ Scan(...any) error }
	extra any
}

func (x rowWithExtra) Scan(dest ...any) error { return x.r.Scan(append(dest, x.extra)...) }

// scopedScan loads a scan a scoped person may see: one of a source in
// their scope, filtered to their findings.
func (s *Server) scopedScan(id string, sc Scoper) (*scan.Result, error) {
	var agent, loc string
	if err := s.db.QueryRow(`SELECT agent_id, location FROM scans WHERE id = ?`, id).Scan(&agent, &loc); err != nil {
		return nil, err
	}
	sv, err := s.scopedView(sc)
	if err != nil {
		return nil, err
	}
	if _, ok := sv.sources[sourceKey(agent, loc)]; !ok {
		return nil, errOutOfScope
	}
	res, err := s.loadScan(id)
	if err != nil {
		return nil, err
	}
	return FilterResult(res, sc), nil
}

var errOutOfScope = errors.New("not in your applications")

// scopedScans lists the newest scan of each source in scope.
func (s *Server) scopedScans(sc Scoper) ([]api.ScanSummary, error) {
	sv, err := s.scopedView(sc)
	if err != nil {
		return nil, err
	}
	out := append([]api.ScanSummary{}, sv.overview.Latest...)
	return out, nil
}
