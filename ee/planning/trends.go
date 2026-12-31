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
func (x *Extension) BuildTrends(days int) (*Trends, error) { return x.buildTrends(days, nil) }

// buildTrends is BuildTrends for the systems m holds (nil: all).
func (x *Extension) buildTrends(days int, m *plan.ScopeMatcher) (*Trends, error) {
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
		if m != nil && !m.Has(s.ID) {
			continue
		}
		sysIdx[s.ID] = len(t.Systems)
		t.Systems = append(t.Systems, SystemTrend{ID: s.ID, Name: s.Name, Owner: s.Owner, Points: []SystemPoint{}})
	}
	var prevEx string
	latest := map[string]string{} // source → scan id
	cfg := configKey(c, time.Time{})
	i := 0
	var prev *TrendPoint
	var prevSys map[string]SystemPoint
	used := map[string]bool{}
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
		active := activeExceptions(c.Exceptions, day)
		exKey := exceptionsKey(active)
		if !changed && exKey == prevEx {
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
		prevEx = exKey
		// Each source's contribution is computed once per scan and kept, so
		// the history is replayed from small counts, not from the scans.
		sum := tally{sys: map[string]*sysTally{}, byRisk: map[string]int{}}
		for _, id := range latest {
			k := id + "|" + cfg + "|" + exKey
			used[k] = true
			tl, err := x.tally(k, id, c, active, d)
			if err != nil {
				return nil, err
			}
			sum.add(tl)
		}
		p := TrendPoint{Date: day, Score: scan.Score(scan.Summary{ByRisk: sum.byRisk, TestCode: sum.testCode}), Progress: percent(sum.ready, sum.ready+sum.atRisk+sum.excepted),
			AtRisk: sum.atRisk, Critical: sum.byRisk[algo.RiskCritical.String()], QuantumVulnerable: sum.qv, Owned: sum.owned, Sources: len(latest)}
		if m != nil {
			p = x.scopedPoint(day, latest, cfg, exKey, m)
		}
		t.Points = append(t.Points, p)
		prev = &p
		prevSys = map[string]SystemPoint{}
		for _, sys := range c.Systems {
			if _, ok := sysIdx[sys.ID]; !ok {
				continue
			}
			st := sum.sys[sys.ID]
			if st == nil || (st.findings == 0 && !st.sharedSeen) {
				continue // not scanned yet: no point, rather than a false zero
			}
			sp := SystemPoint{Date: day, AtRisk: st.atRisk, Critical: st.critical}
			prevSys[sys.ID] = sp
			t.Systems[sysIdx[sys.ID]].Points = append(t.Systems[sysIdx[sys.ID]].Points, sp)
		}
	}
	x.forgetTallies(used)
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
	var t *Trends
	var err error
	var m *plan.ScopeMatcher
	if p.Scope != nil {
		c, cerr := x.config()
		if cerr != nil {
			server.WriteError(w, 500, cerr.Error())
			return
		}
		m, _ = x.scopeFor(p, c)
	}
	x.s.Heavy(func() { t, err = x.buildTrends(days, m) })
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

// tally is what one scan contributes to a day of the trend.
type tally struct {
	atRisk, ready, excepted, owned, qv int
	byRisk                             map[string]int
	testCode                           map[string]int // in byRisk too; not scored
	sys                                map[string]*sysTally
}

type sysTally struct {
	findings, atRisk, critical int
	ready, excepted, owned, qv int
	byRisk                     map[string]int
	testCode                   map[string]int
	sharedSeen                 bool
}

func (t *tally) add(o *tally) {
	t.atRisk += o.atRisk
	t.ready += o.ready
	t.excepted += o.excepted
	t.owned += o.owned
	t.qv += o.qv
	for k, v := range o.byRisk {
		t.byRisk[k] += v
	}
	for k, v := range o.testCode {
		if t.testCode == nil {
			t.testCode = map[string]int{}
		}
		t.testCode[k] += v
	}
	for id, s := range o.sys {
		d := t.sys[id]
		if d == nil {
			d = &sysTally{}
			t.sys[id] = d
		}
		d.findings += s.findings
		d.atRisk += s.atRisk
		d.critical += s.critical
		d.ready += s.ready
		d.excepted += s.excepted
		d.owned += s.owned
		d.qv += s.qv
		if d.byRisk == nil {
			d.byRisk = map[string]int{}
		}
		for k, v := range s.byRisk {
			d.byRisk[k] += v
		}
		for k, v := range s.testCode {
			if d.testCode == nil {
				d.testCode = map[string]int{}
			}
			d.testCode[k] += v
		}
		d.sharedSeen = d.sharedSeen || s.sharedSeen
	}
}

// tally returns (and keeps) one scan's contribution under the given
// applications and exceptions.
func (x *Extension) tally(key, scanID string, c *plan.Config, active []plan.Exception, d time.Time) (*tally, error) {
	x.tallyMu.Lock()
	tl := x.tallies[key]
	x.tallyMu.Unlock()
	if tl != nil {
		return tl, nil
	}
	r, err := x.s.ScanResult(scanID)
	if err != nil {
		return nil, err
	}
	pl := plan.BuildSeq(func(yield func(*scan.Result) bool) { yield(r) }, c.Systems, active, d, plan.BuildOptions{MaxItems: 1})
	tl = &tally{atRisk: pl.Totals.AtRisk, ready: pl.Totals.Ready, excepted: pl.Totals.Excepted, owned: pl.Totals.Owned,
		qv: r.Summary.QuantumVulnerable, byRisk: map[string]int{}, sys: map[string]*sysTally{}}
	for k, v := range r.Summary.ByRisk {
		tl.byRisk[k] = v
	}
	tl.testCode = r.Summary.TestCode
	for _, st := range pl.Systems {
		if st.Findings > 0 || !st.NoEvidence {
			owned := 0
			if plan.RealOwner(st.System.Owner) {
				owned = st.AtRisk
			}
			tl.sys[st.System.ID] = &sysTally{findings: st.Findings, atRisk: st.AtRisk, critical: st.Critical, sharedSeen: !st.NoEvidence && st.Findings == 0,
				ready: st.Ready, excepted: st.Excepted, owned: owned, qv: st.QuantumVulnerable, byRisk: st.ByRisk, testCode: st.TestCode}
		}
	}
	x.tallyMu.Lock()
	if x.tallies == nil {
		x.tallies = map[string]*tally{}
	}
	x.tallies[key] = tl
	x.tallyMu.Unlock()
	return tl, nil
}

// forgetTallies drops contributions the last replay did not use (scans
// deleted, or computed under an older configuration).
func (x *Extension) forgetTallies(used map[string]bool) {
	x.tallyMu.Lock()
	defer x.tallyMu.Unlock()
	for k := range x.tallies {
		if !used[k] {
			delete(x.tallies, k)
		}
	}
}

// activeExceptions are those not yet expired on day.
func activeExceptions(es []plan.Exception, day string) []plan.Exception {
	var out []plan.Exception
	for _, e := range es {
		if e.Expires >= day {
			out = append(out, e)
		}
	}
	return out
}

func exceptionsKey(es []plan.Exception) string {
	var b []byte
	for _, e := range es {
		b = append(b, e.ID...)
		b = append(b, 0)
	}
	return string(b)
}

func percent(n, d int) int {
	if d == 0 {
		return 0
	}
	return n * 100 / d
}

// scopedPoint is a day of the trend counted over the systems in scope.
func (x *Extension) scopedPoint(day string, latest map[string]string, cfg, exKey string, m *plan.ScopeMatcher) TrendPoint {
	p := TrendPoint{Date: day}
	byRisk, testCode := map[string]int{}, map[string]int{}
	ready, excepted := 0, 0
	for _, id := range latest {
		x.tallyMu.Lock()
		tl := x.tallies[id+"|"+cfg+"|"+exKey]
		x.tallyMu.Unlock()
		if tl == nil {
			continue
		}
		counted := false
		for sid, st := range tl.sys {
			if !m.Has(sid) || st.findings == 0 {
				continue
			}
			counted = true
			p.AtRisk += st.atRisk
			p.Critical += st.critical
			p.Owned += st.owned
			p.QuantumVulnerable += st.qv
			ready += st.ready
			excepted += st.excepted
			for k, v := range st.byRisk {
				byRisk[k] += v
			}
			for k, v := range st.testCode {
				testCode[k] += v
			}
		}
		if counted {
			p.Sources++
		}
	}
	p.Score = scan.Score(scan.Summary{ByRisk: byRisk, TestCode: testCode})
	p.Progress = percent(ready, ready+p.AtRisk+excepted)
	return p
}
