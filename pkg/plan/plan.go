// Package plan turns scan findings into a migration plan: findings are
// grouped into systems with owners and target dates, scored with a
// transparent priority, filtered by documented exceptions, and summarized
// for leadership (board report, JSON, CSV).
//
// The score is deliberately simple and explained factor by factor, so a
// reviewer can see why one item comes before another and challenge it.
package plan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

// Data classifications, from least to most sensitive.
var classifications = map[string]int{"": 0, "public": 0, "internal": 5, "confidential": 10, "restricted": 25}

// Exposure levels and their points.
var exposures = map[string]int{"": 10, "internal": 10, "backup": 15, "third-party": 20, "internet": 20}

// System is a group of assets with one owner, such as an application, a
// backup set or a set of endpoints.
type System struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Owner          string   `json:"owner,omitempty"`
	Classification string   `json:"classification,omitempty"` // public, internal, confidential, restricted
	SecrecyYears   int      `json:"secrecy_years,omitempty"`  // how long the data must stay secret; default from classification
	Exposure       string   `json:"exposure,omitempty"`       // internet, third-party, backup, internal
	Patterns       []string `json:"patterns"`                 // location prefixes, or globs with * and ?
	TargetDate     string   `json:"target_date,omitempty"`    // YYYY-MM-DD: migration milestone
	Notes          string   `json:"notes,omitempty"`
}

// secrecy returns the system's secrecy horizon in years.
func (s *System) secrecy() int {
	if s.SecrecyYears > 0 {
		return s.SecrecyYears
	}
	return classifications[s.Classification]
}

// Exception is a documented risk acceptance: matching findings are left out
// of the work list until the exception expires.
type Exception struct {
	ID       string `json:"id"`
	Pattern  string `json:"pattern"`
	Reason   string `json:"reason"`
	Approver string `json:"approver"`
	Expires  string `json:"expires"` // YYYY-MM-DD
	Ticket   string `json:"ticket,omitempty"`
}

// Config holds the planning inputs maintained by people.
type Config struct {
	Organization string      `json:"organization,omitempty"`
	Systems      []System    `json:"systems"`
	Exceptions   []Exception `json:"exceptions,omitempty"`
}

const dateLayout = "2006-01-02"

func validDate(s string) bool {
	_, err := time.Parse(dateLayout, s)
	return err == nil
}

// Validate checks a configuration and reports every problem found.
func (c *Config) Validate() error {
	var errs []error
	ids := map[string]bool{}
	for i, s := range c.Systems {
		where := fmt.Sprintf("systems[%d] (%s)", i, s.ID)
		if s.ID == "" || s.Name == "" {
			errs = append(errs, fmt.Errorf("%s: id and name are required", where))
		}
		if ids[s.ID] {
			errs = append(errs, fmt.Errorf("%s: duplicate id", where))
		}
		ids[s.ID] = true
		if len(s.Patterns) == 0 {
			errs = append(errs, fmt.Errorf("%s: at least one location pattern is required", where))
		}
		if _, ok := classifications[s.Classification]; !ok {
			errs = append(errs, fmt.Errorf("%s: classification %q must be public, internal, confidential or restricted", where, s.Classification))
		}
		if _, ok := exposures[s.Exposure]; !ok {
			errs = append(errs, fmt.Errorf("%s: exposure %q must be internet, third-party, backup or internal", where, s.Exposure))
		}
		if s.SecrecyYears < 0 || s.SecrecyYears > 100 {
			errs = append(errs, fmt.Errorf("%s: secrecy_years must be between 0 and 100", where))
		}
		if s.TargetDate != "" && !validDate(s.TargetDate) {
			errs = append(errs, fmt.Errorf("%s: target_date %q is not YYYY-MM-DD", where, s.TargetDate))
		}
	}
	exIDs := map[string]bool{}
	for i, e := range c.Exceptions {
		where := fmt.Sprintf("exceptions[%d] (%s)", i, e.ID)
		if e.ID == "" || e.Pattern == "" || e.Reason == "" {
			errs = append(errs, fmt.Errorf("%s: id, pattern and reason are required", where))
		}
		if exIDs[e.ID] {
			errs = append(errs, fmt.Errorf("%s: duplicate id", where))
		}
		exIDs[e.ID] = true
		if e.Approver == "" {
			errs = append(errs, fmt.Errorf("%s: an approver is required (who accepted the risk)", where))
		}
		if !validDate(e.Expires) {
			errs = append(errs, fmt.Errorf("%s: an expiry date (YYYY-MM-DD) is required; exceptions cannot be permanent", where))
		}
	}
	return errors.Join(errs...)
}

// ParseConfig decodes and validates a JSON configuration.
func ParseConfig(b []byte) (*Config, error) {
	var c Config
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("plan config: %w", err)
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// matches reports whether a location matches a pattern, and how specific
// the match is (longer patterns win). A pattern without * or ? is a prefix.
func matches(pattern, loc string) (bool, int) {
	if !strings.ContainsAny(pattern, "*?") {
		return strings.HasPrefix(loc, pattern), len(pattern)
	}
	var b strings.Builder
	b.WriteString("^")
	for _, r := range pattern {
		switch r {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	b.WriteString("$")
	ok, _ := regexp.MatchString(b.String(), loc)
	return ok, len(pattern)
}

// Match returns the system a location belongs to (most specific pattern
// wins), or nil.
func Match(loc string, systems []System) *System {
	var best *System
	bestLen := -1
	for i := range systems {
		for _, p := range systems[i].Patterns {
			if ok, n := matches(p, loc); ok && n > bestLen {
				best, bestLen = &systems[i], n
			}
		}
	}
	return best
}

// Factor is one part of a priority score.
type Factor struct {
	Name   string `json:"name"`
	Points int    `json:"points"`
	Why    string `json:"why"`
}

// Priority is a finding's score (0-100, higher first) and its explanation.
type Priority struct {
	Score   int      `json:"score"`
	Factors []Factor `json:"factors"`
}

const defaultSecrecy = 10 // assumed for findings outside any system

var riskPoints = map[algo.Risk]int{algo.RiskNone: 0, algo.RiskLow: 5, algo.RiskMedium: 12, algo.RiskHigh: 22, algo.RiskCritical: 30}

// Score computes a finding's priority. sys may be nil.
//
//	secrecy horizon  0-35  years the data must stay secret (25+ = 35)
//	exposure         10-20 internet or third parties > backups > internal
//	crypto risk      0-30  the finding's risk level
//	effort           3-15  quick wins first: header-only rewrap > re-encrypt > manual
func Score(f scan.Finding, sys *System) Priority {
	if f.Risk == algo.RiskNone && !f.QuantumVulnerable {
		return Priority{Factors: []Factor{{"crypto risk", 0, "no cryptographic risk found"}}}
	}
	var p Priority
	years, why := defaultSecrecy, fmt.Sprintf("not assigned to a system; assumed %d years", defaultSecrecy)
	exposure := ""
	if sys != nil {
		years, exposure = sys.secrecy(), sys.Exposure
		why = fmt.Sprintf("%s data must stay secret for %d years", orDefault(sys.Classification, "unclassified"), years)
	}
	pts := min(years, 25) * 35 / 25
	p.Factors = append(p.Factors, Factor{"secrecy horizon", pts, why})

	ep := exposures[exposure]
	p.Factors = append(p.Factors, Factor{"exposure", ep, "exposure: " + orDefault(exposure, "unknown")})

	rp := riskPoints[f.Risk]
	p.Factors = append(p.Factors, Factor{"crypto risk", rp, fmt.Sprintf("%s risk (%s)", f.Risk, algoNames(f))})

	var eff int
	var ew string
	switch f.Migrate {
	case scan.MigrateRewrap:
		eff, ew = 15, "quick win: header-only rewrap, no plaintext or downtime"
	case scan.MigrateWithKey:
		eff, ew = 8, "re-encrypt with the current key"
	default:
		eff, ew = 3, "manual change: rotate keys, reissue certificates or change code"
	}
	p.Factors = append(p.Factors, Factor{"effort", eff, ew})

	for _, x := range p.Factors {
		p.Score += x.Points
	}
	p.Score = min(p.Score, 100)
	return p
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func algoNames(f scan.Finding) string {
	var n []string
	for _, a := range f.Algorithms {
		n = append(n, a.Name)
	}
	if len(n) == 0 {
		return f.Format
	}
	return strings.Join(n, ", ")
}

// Item is a scored finding.
type Item struct {
	Finding   scan.Finding `json:"finding"`
	System    string       `json:"system,omitempty"`
	Owner     string       `json:"owner,omitempty"`
	Priority  Priority     `json:"priority"`
	Exception string       `json:"exception,omitempty"` // ID of the exception that covers it
}

// SystemStatus is a system's migration progress.
type SystemStatus struct {
	System   System `json:"system"`
	Findings int    `json:"findings"`
	AtRisk   int    `json:"at_risk"`
	Ready    int    `json:"ready"`
	Excepted int    `json:"excepted"`
	Progress int    `json:"progress"` // percent of in-scope findings that are ready
	Overdue  bool   `json:"overdue"`
	TopScore int    `json:"top_score"`
}

// Totals summarize the plan.
type Totals struct {
	Findings   int `json:"findings"`
	AtRisk     int `json:"at_risk"`
	Ready      int `json:"ready"`
	Excepted   int `json:"excepted"`
	Unassigned int `json:"unassigned"` // at-risk findings outside any system
	Overdue    int `json:"overdue_systems"`
	Progress   int `json:"progress"`
}

// TrendPoint is the number of quantum-vulnerable findings on a date, across
// the latest scan of every source known on that date.
type TrendPoint struct {
	Date   string `json:"date"`
	AtRisk int    `json:"at_risk"`
}

// Plan is the generated migration plan.
type Plan struct {
	Generated         time.Time      `json:"generated"`
	Organization      string         `json:"organization,omitempty"`
	Totals            Totals         `json:"totals"`
	Systems           []SystemStatus `json:"systems"`
	TopRisks          []Item         `json:"top_risks"`
	Items             []Item         `json:"items"`
	Exceptions        []Exception    `json:"exceptions,omitempty"`
	ExpiredExceptions []Exception    `json:"expired_exceptions,omitempty"`
	Trend             []TrendPoint   `json:"trend,omitempty"`
}

// TopN is the number of top risks listed.
const TopN = 10

func ready(f scan.Finding) bool { return f.Risk == algo.RiskNone && !f.QuantumVulnerable }

// Build scores all findings and computes progress per system.
func Build(results []*scan.Result, systems []System, exceptions []Exception, now time.Time) *Plan {
	today := now.UTC().Format(dateLayout)
	p := &Plan{Generated: now.UTC(), Systems: []SystemStatus{}, TopRisks: []Item{}, Items: []Item{}}
	var active []Exception
	for _, e := range exceptions {
		if e.Expires < today {
			p.ExpiredExceptions = append(p.ExpiredExceptions, e)
		} else {
			active = append(active, e)
		}
	}
	p.Exceptions = active
	status := map[string]*SystemStatus{}
	for _, s := range systems {
		status[s.ID] = &SystemStatus{System: s}
	}
	for _, r := range results {
		for _, f := range r.Findings {
			sys := Match(f.Location, systems)
			it := Item{Finding: f, Priority: Score(f, sys)}
			var st *SystemStatus
			if sys != nil {
				it.System, it.Owner = sys.ID, sys.Owner
				st = status[sys.ID]
				st.Findings++
			}
			for _, e := range active {
				if ok, _ := matches(e.Pattern, f.Location); ok && !ready(f) {
					it.Exception = e.ID
					break
				}
			}
			p.Totals.Findings++
			switch {
			case it.Exception != "":
				p.Totals.Excepted++
				if st != nil {
					st.Excepted++
				}
			case ready(f):
				p.Totals.Ready++
				if st != nil {
					st.Ready++
				}
			default:
				p.Totals.AtRisk++
				if st != nil {
					st.AtRisk++
					st.TopScore = max(st.TopScore, it.Priority.Score)
				} else {
					p.Totals.Unassigned++
				}
			}
			p.Items = append(p.Items, it)
		}
	}
	p.Totals.Progress = percent(p.Totals.Ready, p.Totals.Ready+p.Totals.AtRisk)
	for _, s := range systems {
		st := status[s.ID]
		st.Progress = percent(st.Ready, st.Ready+st.AtRisk)
		st.Overdue = st.AtRisk > 0 && s.TargetDate != "" && s.TargetDate < today
		if st.Overdue {
			p.Totals.Overdue++
		}
		p.Systems = append(p.Systems, *st)
	}
	// Systems: overdue first, then nearest target date, then highest score.
	sort.SliceStable(p.Systems, func(i, j int) bool {
		a, b := p.Systems[i], p.Systems[j]
		if a.Overdue != b.Overdue {
			return a.Overdue
		}
		ad, bd := orDefault(a.System.TargetDate, "9999"), orDefault(b.System.TargetDate, "9999")
		if ad != bd {
			return ad < bd
		}
		return a.TopScore > b.TopScore
	})
	sort.SliceStable(p.Items, func(i, j int) bool { return p.Items[i].Priority.Score > p.Items[j].Priority.Score })
	for _, it := range p.Items {
		if len(p.TopRisks) == TopN {
			break
		}
		if it.Exception == "" && !ready(it.Finding) {
			p.TopRisks = append(p.TopRisks, it)
		}
	}
	return p
}

func percent(n, d int) int {
	if d == 0 {
		return 100
	}
	return n * 100 / d
}
