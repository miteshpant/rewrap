// SPDX-License-Identifier: FSL-1.1-ALv2

package planning

import (
	"encoding/csv"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/plan"
	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/server"
	"github.com/miteshpant/rewrap/server/api"
)

// The trend dashboard replays scan history: for every day, the latest scan
// of each source known by the end of that day, scored and assigned to
// applications exactly as today's plan is (with today's applications and
// exceptions, so lines are comparable over time).

// TrendPoint is the organization on one day.
type TrendPoint struct {
	Date              string `json:"date"`
	Score             int    `json:"score"`    // 100 = nothing at risk
	Progress          int    `json:"progress"` // percent of findings already safe (post-quantum or fixed)
	AtRisk            int    `json:"at_risk"`
	Critical          int    `json:"critical"`
	QuantumVulnerable int    `json:"quantum_vulnerable"`
	Owned             int    `json:"owned"` // at risk with an owner
	Sources           int    `json:"sources"`
}

// SystemPoint is one application on one day.
type SystemPoint struct {
	Date     string `json:"date"`
	AtRisk   int    `json:"at_risk"`
	Critical int    `json:"critical"`
}

// SystemTrend is one application's history.
type SystemTrend struct {
	ID     string        `json:"id"`
	Name   string        `json:"name"`
	Owner  string        `json:"owner,omitempty"`
	Points []SystemPoint `json:"points"`
	Start  int           `json:"start"`  // at risk on the first day it has data
	Now    int           `json:"now"`    // at risk on the last day
	Change int           `json:"change"` // now - start (negative is better)
}

// Trends is the dashboard's data.
type Trends struct {
	Days    int           `json:"days"`
	From    string        `json:"from"`
	To      string        `json:"to"`
	Points  []TrendPoint  `json:"points"`
	Systems []SystemTrend `json:"systems"`
}

const dateLayout = "2006-01-02"

// BuildTrends computes the last days days of history, up to now.
func (x *Extension) BuildTrends(days int) (*Trends, error) {
	if days < 1 || days > 730 {
		return nil, fmt.Errorf("days must be between 1 and 730")
	}
	c, err := x.config()
	if err != nil {
		return nil, err
	}
	now := x.Now().UTC()
	first := now.AddDate(0, 0, -(days - 1)).Format(dateLayout)
	rows, err := x.s.DB().Query(`SELECT id, agent_id, location, finished FROM scans WHERE finished <= ? ORDER BY finished`, now.Format(time.RFC3339Nano))
	if err != nil {
		return nil, err
	}
	type scanRef struct{ id, source, day string }
	var refs []scanRef
	for rows.Next() {
		var id, agent, loc, finished string
		if err := rows.Scan(&id, &agent, &loc, &finished); err != nil {
			rows.Close()
			return nil, err
		}
		day := finished
		if len(day) >= 10 {
			day = day[:10]
		}
		refs = append(refs, scanRef{id, agent + "\x00" + loc, day})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	t := &Trends{Days: days, From: first, To: now.Format(dateLayout), Points: []TrendPoint{}, Systems: []SystemTrend{}}
	sysIdx := map[string]int{}
	for _, s := range c.Systems {
		sysIdx[s.ID] = len(t.Systems)
		t.Systems = append(t.Systems, SystemTrend{ID: s.ID, Name: s.Name, Owner: s.Owner, Points: []SystemPoint{}})
	}
	latest := map[string]string{} // source → scan id
	loaded := map[string]*scan.Result{}
	i := 0
	var prev *TrendPoint
	var prevSys map[string]SystemPoint
	for d := now.AddDate(0, 0, -(days - 1)); !d.After(now); d = d.AddDate(0, 0, 1) {
		day := d.Format(dateLayout)
		changed := prev == nil
		for ; i < len(refs) && refs[i].day <= day; i++ {
			latest[refs[i].source] = refs[i].id
			changed = true
		}
		if len(latest) == 0 {
			continue // no scans yet
		}
		if !changed {
			// Carry the last day forward: nothing was rescanned.
			p := *prev
			p.Date = day
			t.Points = append(t.Points, p)
			for id, sp := range prevSys {
				sp.Date = day
				t.Systems[sysIdx[id]].Points = append(t.Systems[sysIdx[id]].Points, sp)
			}
			continue
		}
		var results []*scan.Result
		for _, id := range latest {
			r := loaded[id]
			if r == nil {
				if r, err = x.s.ScanResult(id); err != nil {
					return nil, err
				}
				loaded[id] = r
			}
			results = append(results, r)
		}
		sort.Slice(results, func(a, b int) bool { return results[a].Source < results[b].Source })
		pl := plan.Build(results, c.Systems, c.Exceptions, d)
		sum := scan.Summary{ByRisk: map[string]int{}}
		for _, r := range results {
			for k, v := range r.Summary.ByRisk {
				sum.ByRisk[k] += v
			}
			sum.QuantumVulnerable += r.Summary.QuantumVulnerable
		}
		p := TrendPoint{Date: day, Score: scan.Score(sum), Progress: pl.Totals.Progress, AtRisk: pl.Totals.AtRisk, Critical: sum.ByRisk[algo.RiskCritical.String()],
			QuantumVulnerable: sum.QuantumVulnerable, Owned: pl.Totals.Owned, Sources: len(results)}
		t.Points = append(t.Points, p)
		prev = &p
		crit := map[string]int{}
		for _, it := range pl.Items {
			if it.System != "" && it.Exception == "" && it.Finding.Risk == algo.RiskCritical {
				crit[it.System]++
			}
		}
		prevSys = map[string]SystemPoint{}
		for _, st := range pl.Systems {
			if st.NoEvidence {
				continue // not scanned yet: no point, rather than a false zero
			}
			sp := SystemPoint{Date: day, AtRisk: st.AtRisk, Critical: crit[st.System.ID]}
			prevSys[st.System.ID] = sp
			t.Systems[sysIdx[st.System.ID]].Points = append(t.Systems[sysIdx[st.System.ID]].Points, sp)
		}
	}
	for k := range t.Systems {
		s := &t.Systems[k]
		if n := len(s.Points); n > 0 {
			s.Start, s.Now = s.Points[0].AtRisk, s.Points[n-1].AtRisk
			s.Change = s.Now - s.Start
		}
	}
	// Most at risk now first; ties by name.
	sort.SliceStable(t.Systems, func(a, b int) bool {
		if t.Systems[a].Now != t.Systems[b].Now {
			return t.Systems[a].Now > t.Systems[b].Now
		}
		return t.Systems[a].Name < t.Systems[b].Name
	})
	return t, nil
}

func (x *Extension) trends(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	days := 90
	if v := r.URL.Query().Get("days"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			server.WriteError(w, 400, "days must be a number")
			return
		}
		days = n
	}
	t, err := x.BuildTrends(days)
	if err != nil {
		server.WriteError(w, 400, err.Error())
		return
	}
	if r.URL.Query().Get("format") != "csv" {
		server.WriteJSON(w, 200, t)
		return
	}
	// One row per day and scope (the organization, then each application),
	// ready for a spreadsheet pivot or a board slide.
	x.s.AuditRead(p, "trends.export", "csv")
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="rewrap-trends-%s.csv"`, t.To))
	cw := csv.NewWriter(w)
	cw.Write([]string{"date", "scope", "owner", "score", "progress", "at_risk", "critical", "quantum_vulnerable", "owned"})
	for _, pt := range t.Points {
		cw.Write([]string{pt.Date, "organization", "", strconv.Itoa(pt.Score), strconv.Itoa(pt.Progress), strconv.Itoa(pt.AtRisk), strconv.Itoa(pt.Critical), strconv.Itoa(pt.QuantumVulnerable), strconv.Itoa(pt.Owned)})
	}
	for _, s := range t.Systems {
		for _, sp := range s.Points {
			cw.Write([]string{sp.Date, safeCell(s.Name), safeCell(s.Owner), "", "", strconv.Itoa(sp.AtRisk), strconv.Itoa(sp.Critical), "", ""})
		}
	}
	cw.Flush()
}

// safeCell keeps a spreadsheet from reading a cell as a formula.
func safeCell(s string) string {
	if s != "" && (s[0] == '=' || s[0] == '+' || s[0] == '-' || s[0] == '@' || s[0] == '\t' || s[0] == '\r') {
		return "'" + s
	}
	return s
}
