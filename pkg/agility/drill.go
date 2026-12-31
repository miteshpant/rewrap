// SPDX-License-Identifier: FSL-1.1-ALv2

package agility

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/plan"
	"github.com/miteshpant/rewrap/pkg/scan"
)

// Settings tune a drill to an organization: how long each kind of work
// takes there, which places need a different path than their format
// suggests, and the window the agility score counts against.
type Settings struct {
	// WindowDays is the agility score's window: the share of affected
	// usage that could be switched within this many days (default 30).
	WindowDays int `json:"window_days,omitempty"`
	// Effort replaces the default days for one item of a path, as
	// [fewest, most].
	Effort map[Path][2]float64 `json:"effort,omitempty"`
	// Overrides give places a path their format does not show, such as
	// keys that live in an HSM.
	Overrides []Override `json:"overrides,omitempty"`
}

// Override sets the switch path for every finding whose location matches
// Pattern (as in the planning file: a prefix, a glob, host:NAME or
// bucket:NAME).
type Override struct {
	Pattern string `json:"pattern"`
	Path    Path   `json:"path"`
	Reason  string `json:"reason,omitempty"`
}

// ParseSettings reads and checks drill settings written as JSON.
func ParseSettings(b []byte) (Settings, error) {
	var s Settings
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return s, fmt.Errorf("drill settings: %w", err)
	}
	var errs []error
	if s.WindowDays < 0 || s.WindowDays > 3650 {
		errs = append(errs, fmt.Errorf("window_days %d: use 1 to 3650", s.WindowDays))
	}
	for p, r := range s.Effort {
		if _, err := ParsePath(string(p)); err != nil || p == Unknown {
			errs = append(errs, fmt.Errorf("effort: %q is not a path with an effort (config, library, reissue, code, reencrypt, vendor or hardware)", p))
		}
		if r[0] <= 0 || r[1] < r[0] {
			errs = append(errs, fmt.Errorf("effort.%s: give [fewest, most] days, both above zero", p))
		}
	}
	for i, o := range s.Overrides {
		if strings.TrimSpace(o.Pattern) == "" {
			errs = append(errs, fmt.Errorf("overrides[%d]: pattern is required", i))
		}
		if _, err := ParsePath(string(o.Path)); err != nil {
			errs = append(errs, fmt.Errorf("overrides[%d]: %w", i, err))
		}
	}
	return s, errors.Join(errs...)
}

// defaultEffort is the days one item of each path takes, fewest to most,
// before scaling by the number of findings. Teams replace them with
// Settings.Effort once they know their own.
var defaultEffort = map[Path][2]float64{
	Config:    {0.5, 2},
	Library:   {3, 10},
	Reissue:   {1, 5},
	Code:      {5, 20},
	Reencrypt: {1, 5},
	Vendor:    {5, 20}, // applying an update the vendor has shipped
	Hardware:  {60, 180},
}

// stage orders the work inside one system: what others depend on first.
// Libraries come first (nothing else can switch until they support the new
// algorithm); then CAs; then certificates, settings and code; stored data
// last, once the new keys exist. Suppliers and hardware are in stage 1 too,
// but on a track of their own: waiting for a vendor's firmware delays that
// product only, not the system's other work.
func stage(p Path, ca bool) int {
	switch p {
	case Library, Vendor, Hardware:
		return 1
	case Reissue:
		if ca {
			return 2
		}
		return 3
	case Config, Code:
		return 3
	case Reencrypt:
		return 4
	}
	return 3
}

// ownTrack reports whether a path's work runs on its own, without holding
// up the system's other stages.
func ownTrack(p Path) bool { return p == Vendor || p == Hardware }

// StageNames names the stages for reports.
var StageNames = map[int]string{1: "libraries, suppliers and hardware", 2: "certificate authorities", 3: "certificates, keys, settings and code", 4: "stored data"}

// Options configure one drill.
type Options struct {
	Params   map[string]string
	Settings Settings
	Now      time.Time
	// Annotate keeps every affected finding in Report.Annotated, labelled
	// with its switch path, stage and finishing day (for a CBOM export).
	// It holds the affected findings in memory: for the command line, not
	// for a server reading millions.
	Annotate bool
	// WithFix estimates configuration and library work that `rewrap fix`
	// rules fully cover as review, merge and deployment only.
	WithFix bool
}

// Item is one piece of work: one system's findings that share a switch
// path.
type Item struct {
	System     string     `json:"system"` // ID; empty when not assigned to a system
	SystemName string     `json:"system_name"`
	Owner      string     `json:"owner,omitempty"`
	Path       Path       `json:"path"`
	CA         bool       `json:"ca,omitempty"` // certificate authorities, reissued before their certificates
	Stage      int        `json:"stage"`
	Findings   int        `json:"findings"`
	Excepted   int        `json:"excepted,omitempty"` // under a documented exception, still affected
	Weight     float64    `json:"weight"`
	Algorithms []string   `json:"algorithms,omitempty"`
	Formats    []string   `json:"formats,omitempty"`
	Examples   []string   `json:"examples,omitempty"`
	Vendor     string     `json:"vendor,omitempty"`
	Deadline   string     `json:"deadline,omitempty"`
	Unknown    bool       `json:"unknown,omitempty"` // effort cannot be estimated
	Why        string     `json:"why"`               // how the effort was estimated, or why it cannot be
	Effort     [2]float64 `json:"effort_days"`
	Start      [2]float64 `json:"start_days"`
	End        [2]float64 `json:"end_days"`
	// Fix is how many of the findings `rewrap fix` takes on, and how.
	Fix *FixCover `json:"fix,omitempty"`
}

// SystemResult is one system's part of the drill.
type SystemResult struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Owner      string     `json:"owner,omitempty"`
	Findings   int        `json:"findings"`
	Items      int        `json:"items"`
	End        [2]float64 `json:"end_days"`
	Unknown    bool       `json:"unknown,omitempty"` // some work cannot be estimated
	Deadline   string     `json:"deadline,omitempty"`
	TargetDate string     `json:"target_date,omitempty"`
	Late       bool       `json:"late,omitempty"` // the slowest estimate ends after the deadline
}

// Report is a drill's result.
type Report struct {
	Scenario     Scenario          `json:"scenario"`
	Params       map[string]string `json:"params,omitempty"`
	Organization string            `json:"organization,omitempty"`
	Generated    time.Time         `json:"generated"`
	// Scanned counts every finding read; Affected those the scenario
	// touches.
	Scanned    int          `json:"scanned"`
	Affected   int          `json:"affected"`
	Excepted   int          `json:"excepted"`
	Unassigned int          `json:"unassigned"` // affected, outside every system
	OutOfScope int          `json:"out_of_scope,omitempty"`
	ByPath     map[Path]int `json:"by_path"`
	// Score is the agility score: the share of affected usage, weighted by
	// priority, that could be switched within WindowDays, 0 to 100.
	Score      int     `json:"score"`
	WindowDays int     `json:"window_days"`
	Median     float64 `json:"median_days"` // half the affected findings could switch within this
	P90        float64 `json:"p90_days"`
	Slowest    float64 `json:"slowest_days"` // the critical path's most estimate
	Unknown    int     `json:"unknown_findings"`
	// Critical is the slowest system's chain of work, one item per stage.
	Critical       []Item         `json:"critical_path"`
	CriticalSystem string         `json:"critical_system,omitempty"`
	Systems        []SystemResult `json:"systems"`
	Items          []Item         `json:"items"`
	Notes          []string       `json:"notes"`
	// Fix counts the affected findings `rewrap fix` takes on; WithFix says
	// whether the estimates assume its rules.
	Fix     FixCover `json:"fix"`
	WithFix bool     `json:"with_fix,omitempty"`
	// Annotated holds the affected findings when Options.Annotate is set,
	// each labelled drill:scenario, drill:switch_path, drill:stage,
	// drill:system and drill:done_by_days.
	Annotated []*scan.Result `json:"-"`
}

type annotation struct {
	res     int
	finding int
	key     itemKey
	subject string
}

type itemKey struct {
	system string
	path   Path
	ca     bool
}

type acc struct {
	item     Item
	algos    map[string]bool
	formats  map[string]bool
	subjects map[string]int // affected certificates by subject, to find CAs
	weights  map[string]float64
	locs     map[string][]string // up to maxExamples locations by subject
}

const maxExamples = 5

// Run runs a drill: the scenario against every finding in the results,
// placed into the planning file's systems.
func Run(results iter.Seq[*scan.Result], cfg *plan.Config, sc Scenario, o Options) (*Report, error) {
	if err := sc.Validate(); err != nil {
		return nil, err
	}
	m, err := sc.Bind(o.Params)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		cfg = &plan.Config{}
	}
	now := o.Now
	if now.IsZero() {
		now = time.Now()
	}
	window := o.Settings.WindowDays
	if window == 0 {
		window = 30
	}
	rep := &Report{Scenario: sc, Params: o.Params, Organization: cfg.Organization, Generated: now.UTC(),
		ByPath: map[Path]int{}, WindowDays: window}

	highValue := map[string]bool{}
	for _, s := range cfg.Systems {
		if s.HVA == "yes" || s.FIPS199 == "high" {
			highValue[s.ID] = true
		}
	}
	scopeAll := sc.HighValueOnly && len(highValue) == 0
	today := now.Format("2006-01-02")

	accs := map[itemKey]*acc{}
	issuers := map[string]bool{}
	var marks []annotation
	for res := range results {
		var kept *scan.Result
		if o.Annotate {
			kept = &scan.Result{Tool: res.Tool, Version: res.Version, Source: res.Source, Host: res.Host, Started: res.Started, Finished: res.Finished}
		}
		for i := range res.Findings {
			f := res.Findings[i]
			rep.Scanned++
			retired, ok := m.Affected(f)
			if !ok {
				continue
			}
			sys := plan.MatchOn(f.Location, res.Host, cfg.Systems)
			if sc.HighValueOnly && !scopeAll && (sys == nil || !highValue[sys.ID]) {
				rep.OutOfScope++
				continue
			}
			path, why := Classify(f)
			for _, ov := range o.Settings.Overrides {
				if plan.MatchPattern(ov.Pattern, f.Location, res.Host) {
					path, why = ov.Path, orDefault(ov.Reason, "set in the drill settings")
				}
			}
			vendor := plan.MatchVendor(f, cfg.Vendors)
			if vendor != nil {
				path = Vendor
			}
			subject := ""
			if path == Reissue {
				subject = f.Labels["subject"]
				// A CA is a certificate that issued others: a self-signed
				// certificate issued only itself.
				if is := f.Labels["issuer"]; is != "" && is != subject {
					issuers[is] = true
				}
			}
			k := itemKey{path: path}
			if sys != nil {
				k.system = sys.ID
			}
			a := accs[k]
			if a == nil {
				a = &acc{item: Item{System: k.system, Path: path, Why: why}, algos: map[string]bool{}, formats: map[string]bool{},
					subjects: map[string]int{}, weights: map[string]float64{}, locs: map[string][]string{}}
				if sys != nil {
					a.item.SystemName, a.item.Owner = sys.Name, sys.Owner
				} else {
					a.item.SystemName = "Not assigned to a system"
				}
				if vendor != nil {
					a.item.Vendor = vendor.ID
				} else if v := f.Labels["vendor"]; v != "" {
					a.item.Vendor = v
				}
				accs[k] = a
			}
			w := float64(max(plan.Score(f, sys).Score, 10))
			a.item.Findings++
			a.item.Weight += w
			if subject != "" {
				a.subjects[subject]++
				a.weights[subject] += w
				if len(a.locs[subject]) < maxExamples {
					a.locs[subject] = append(a.locs[subject], f.Location)
				}
			}
			for _, r := range retired {
				a.algos[r.Name] = true
			}
			a.formats[f.Format] = true
			if len(a.item.Examples) < maxExamples {
				a.item.Examples = append(a.item.Examples, f.Location)
			}
			if d := m.Deadline(retired); d != "" && (a.item.Deadline == "" || d < a.item.Deadline) {
				a.item.Deadline = d
			}
			for _, e := range cfg.Exceptions {
				if e.Expires >= today && plan.MatchPattern(e.Pattern, f.Location, res.Host) {
					a.item.Excepted++
					rep.Excepted++
					break
				}
			}
			if kind := FixKind(f); kind != "" {
				if a.item.Fix == nil {
					a.item.Fix = &FixCover{}
				}
				a.item.Fix.add(kind)
				rep.Fix.add(kind)
			}
			rep.Affected++
			rep.ByPath[path]++
			if sys == nil {
				rep.Unassigned++
			}
			if kept != nil {
				kept.Findings = append(kept.Findings, f)
				marks = append(marks, annotation{res: len(rep.Annotated), finding: len(kept.Findings) - 1, key: k, subject: subject})
			}
		}
		if kept != nil && len(kept.Findings) > 0 {
			rep.Annotated = append(rep.Annotated, kept)
		}
	}

	// Certificates whose subject issued other affected certificates are
	// CAs: they are reissued first, in their own item.
	for k, a := range accs {
		if k.path != Reissue || k.ca {
			continue
		}
		var n int
		var w float64
		caLocs := map[string]bool{}
		var caExamples []string
		for _, subj := range sortedKeys(boolKeys(a.subjects)) {
			if issuers[subj] {
				n += a.subjects[subj]
				w += a.weights[subj]
				for _, l := range a.locs[subj] {
					caLocs[l] = true
					if len(caExamples) < maxExamples {
						caExamples = append(caExamples, l)
					}
				}
			}
		}
		if n == 0 {
			continue
		}
		ck := itemKey{system: k.system, path: Reissue, ca: true}
		ca := &acc{item: a.item, algos: a.algos, formats: a.formats}
		ca.item.CA, ca.item.Findings, ca.item.Weight, ca.item.Excepted = true, n, w, 0
		ca.item.Why = "certificate authorities: reissued before the certificates they sign"
		ca.item.Examples = caExamples
		var rest []string
		for _, l := range a.item.Examples {
			if !caLocs[l] {
				rest = append(rest, l)
			}
		}
		a.item.Examples = rest
		a.item.Findings -= n
		a.item.Weight -= w
		accs[ck] = ca
		if a.item.Findings == 0 {
			delete(accs, k)
		}
	}

	vendors := map[string]plan.Vendor{}
	for _, v := range cfg.Vendors {
		vendors[v.ID] = v
	}
	for _, a := range accs {
		it := &a.item
		it.Stage = stage(it.Path, it.CA)
		it.Algorithms = sortedKeys(a.algos)
		it.Formats = sortedKeys(a.formats)
		if !(o.WithFix && withFix(it)) {
			estimate(it, vendors, o.Settings, now)
		}
		rep.Items = append(rep.Items, *it)
	}
	schedule(rep, cfg, now)
	score(rep)
	annotate(rep, marks, issuers)
	rep.WithFix = o.WithFix
	rep.Notes = notes(rep, sc, cfg, scopeAll)
	return rep, nil
}

func orDefault(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}

func boolKeys(m map[string]int) map[string]bool {
	out := make(map[string]bool, len(m))
	for k := range m {
		out[k] = true
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// estimate sets an item's effort in days. One finding takes the path's
// base time; each doubling of the findings adds the base time again
// (batches share the work: one change, many places).
func estimate(it *Item, vendors map[string]plan.Vendor, s Settings, now time.Time) {
	base, ok := s.Effort[it.Path]
	if !ok {
		base, ok = defaultEffort[it.Path]
	}
	scale := 1 + math.Log2(float64(max(it.Findings, 1)))
	switch it.Path {
	case Unknown:
		it.Unknown, it.Why = true, it.Why+"; no estimate until someone looks"
		return
	case Vendor:
		v, known := vendors[it.Vendor]
		switch {
		case !known:
			it.Unknown, it.Why = true, "supplier not in the planning file: ask them for their post-quantum plan"
			return
		case v.Status == "available" || v.Status == "deployed":
			it.Why = v.Name + " has shipped support: apply their update"
		case v.Status == "planned" && v.DueDate != "":
			due, err := time.Parse("2006-01-02", v.DueDate)
			if err != nil {
				it.Unknown, it.Why = true, v.Name+" planned support, with no valid date"
				return
			}
			days := math.Max(0, due.Sub(now).Hours()/24)
			it.Effort = [2]float64{round1(days + base[0]), round1(days + base[1])}
			it.Why = fmt.Sprintf("%s committed to %s, then their update is applied", v.Name, v.DueDate)
			return
		default:
			it.Unknown, it.Why = true, fmt.Sprintf("%s: status %s, no committed date", v.Name, orDefault(v.Status, "unknown"))
			return
		}
	}
	if !ok {
		it.Unknown = true
		return
	}
	it.Effort = [2]float64{round1(base[0] * scale), round1(base[1] * scale)}
	if it.Path != Vendor {
		it.Why = fmt.Sprintf("%s; %g to %g days for one, %d here", it.Why, base[0], base[1], it.Findings)
	}
}

func round1(f float64) float64 { return math.Round(f*10) / 10 }

// schedule orders each system's items by stage: stages follow each other,
// and items in one stage run side by side. A team is an owner: the systems
// one owner holds are done one after another, highest priority first, and
// all unowned systems share one team. Different owners work in parallel.
// (Splitting a system into many with the same owner therefore saves no
// time; waiting for a supplier or hardware does not hold up the team.)
func schedule(rep *Report, cfg *plan.Config, now time.Time) {
	sysInfo := map[string]plan.System{}
	for _, s := range cfg.Systems {
		sysInfo[s.ID] = s
	}
	bySys := map[string][]int{}
	for i, it := range rep.Items {
		bySys[it.System] = append(bySys[it.System], i)
	}
	// The order each team works in: highest priority weight first, then
	// earliest deadline, then ID.
	type sysOrder struct {
		id, team, deadline string
		weight             float64
	}
	var order []sysOrder
	for id, idx := range bySys {
		team := rep.Items[idx[0]].Owner
		if s, ok := sysInfo[id]; ok && strings.TrimSpace(s.Team) != "" {
			team = "team:" + s.Team // the plan's support group, when given
		}
		o := sysOrder{id: id, team: strings.ToLower(strings.TrimSpace(team))}
		for _, i := range idx {
			o.weight += rep.Items[i].Weight
			if d := rep.Items[i].Deadline; d != "" && (o.deadline == "" || d < o.deadline) {
				o.deadline = d
			}
		}
		order = append(order, o)
	}
	sort.Slice(order, func(i, j int) bool {
		a, b := order[i], order[j]
		if a.weight != b.weight {
			return a.weight > b.weight
		}
		if (a.deadline == "") != (b.deadline == "") {
			return a.deadline != ""
		}
		if a.deadline != b.deadline {
			return a.deadline < b.deadline
		}
		return a.id < b.id
	})
	teamBusy := map[string][2]float64{} // when each team is next free
	for _, o := range order {
		id, idx := o.id, bySys[o.id]
		offset := teamBusy[o.team]
		var stageMax [5][2]float64
		var own [2]float64 // suppliers and hardware, each on its own track
		unknown := false
		for _, i := range idx {
			it := rep.Items[i]
			if it.Unknown {
				unknown = true
				continue
			}
			for b := 0; b < 2; b++ {
				if ownTrack(it.Path) {
					own[b] = math.Max(own[b], it.Effort[b])
				} else {
					stageMax[it.Stage][b] = math.Max(stageMax[it.Stage][b], it.Effort[b])
				}
			}
		}
		var startOf [5][2]float64
		end := offset
		for st := 1; st <= 4; st++ {
			startOf[st] = end
			end[0] += stageMax[st][0]
			end[1] += stageMax[st][1]
		}
		teamBusy[o.team] = end
		end = [2]float64{math.Max(end[0], own[0]), math.Max(end[1], own[1])}
		sr := SystemResult{ID: id, Name: rep.Items[idx[0]].SystemName, Owner: rep.Items[idx[0]].Owner, Items: len(idx),
			End: [2]float64{round1(end[0]), round1(end[1])}, Unknown: unknown}
		for _, i := range idx {
			it := &rep.Items[i]
			sr.Findings += it.Findings
			if it.Deadline != "" && (sr.Deadline == "" || it.Deadline < sr.Deadline) {
				sr.Deadline = it.Deadline
			}
			if it.Unknown {
				continue
			}
			if !ownTrack(it.Path) {
				it.Start = startOf[it.Stage]
			}
			it.End = [2]float64{round1(it.Start[0] + it.Effort[0]), round1(it.Start[1] + it.Effort[1])}
		}
		if s, ok := sysInfo[id]; ok {
			sr.TargetDate = s.TargetDate
		}
		for _, d := range []string{sr.Deadline, sr.TargetDate} {
			if t, err := time.Parse("2006-01-02", d); err == nil && now.Add(time.Duration(sr.End[1]*24)*time.Hour).After(t.Add(24*time.Hour)) {
				sr.Late = true
			}
		}
		rep.Systems = append(rep.Systems, sr)
	}
	sort.Slice(rep.Systems, func(i, j int) bool {
		a, b := rep.Systems[i], rep.Systems[j]
		if a.End[1] != b.End[1] {
			return a.End[1] > b.End[1]
		}
		return a.ID < b.ID
	})
	sort.Slice(rep.Items, func(i, j int) bool {
		a, b := rep.Items[i], rep.Items[j]
		if a.System != b.System {
			return a.System < b.System
		}
		if a.Stage != b.Stage {
			return a.Stage < b.Stage
		}
		return a.Path < b.Path
	})
	// The critical path: the slowest system's longest item in each stage.
	if len(rep.Systems) > 0 {
		crit := rep.Systems[0]
		rep.CriticalSystem = crit.ID
		rep.Slowest = crit.End[1]
		best := map[int]Item{}
		var longest *Item // the slowest supplier or hardware item
		chainEnd := 0.0
		for i, it := range rep.Items {
			if it.System != crit.ID || it.Unknown {
				continue
			}
			if ownTrack(it.Path) {
				if longest == nil || it.End[1] > longest.End[1] {
					longest = &rep.Items[i]
				}
				continue
			}
			chainEnd = math.Max(chainEnd, it.End[1])
			if b, ok := best[it.Stage]; !ok || it.Effort[1] > b.Effort[1] {
				best[it.Stage] = it
			}
		}
		if longest != nil && longest.End[1] >= chainEnd {
			rep.Critical = []Item{*longest}
		} else {
			for st := 1; st <= 4; st++ {
				if it, ok := best[st]; ok {
					rep.Critical = append(rep.Critical, it)
				}
			}
		}
	}
}

// score computes the agility score and the time-to-switch figures.
func score(rep *Report) {
	type point struct {
		days float64
		n    int
	}
	var pts []point
	var total, inWindow float64
	known := 0
	for _, it := range rep.Items {
		total += it.Weight
		if it.Unknown {
			rep.Unknown += it.Findings
			continue
		}
		// Work no system claims has nobody to do it: it is estimated, but
		// never counts as switchable within the window (TR-5).
		if it.System != "" && it.End[1] <= float64(rep.WindowDays) {
			inWindow += it.Weight
		}
		pts = append(pts, point{(it.End[0] + it.End[1]) / 2, it.Findings})
		known += it.Findings
	}
	if total == 0 {
		rep.Score = 100
		return
	}
	rep.Score = int(math.Round(100 * inWindow / total))
	sort.Slice(pts, func(i, j int) bool { return pts[i].days < pts[j].days })
	at := func(q float64) float64 {
		need := int(math.Ceil(q * float64(known)))
		seen := 0
		for _, p := range pts {
			seen += p.n
			if seen >= need {
				return round1(p.days)
			}
		}
		return 0
	}
	if known > 0 {
		rep.Median, rep.P90 = at(0.5), at(0.9)
	}
}

func notes(rep *Report, sc Scenario, cfg *plan.Config, scopeAll bool) []string {
	n := []string{
		"Each system's work follows four stages: libraries; " + StageNames[2] + "; " + StageNames[3] + "; " + StageNames[4] + ". Work in one stage runs side by side; waiting for a supplier or new hardware holds up only that item. One owner's systems are done one after another, highest priority first, and unowned systems share one team; different owners work in parallel.",
		"Effort grows with the number of findings: one takes the path's base time, and each doubling adds the base time again. Replace the defaults with your own in the drill settings.",
		fmt.Sprintf("The agility score counts the affected findings, weighted by priority, whose slowest estimate ends within %d days; work that cannot be estimated never counts.", rep.WindowDays),
	}
	if len(cfg.Systems) == 0 {
		n = append(n, "No planning file: every finding is unassigned, so the drill cannot tell owners or run systems in parallel. Give the planning file for a realistic result.")
	}
	if sc.HighValueOnly && scopeAll {
		n = append(n, "This scenario covers high-value systems, but none is marked (hva \"yes\" or fips199 \"high\" in the planning file), so every system is included.")
	}
	if f := rep.Fix; f.Total() > 0 {
		n = append(n, fmt.Sprintf("rewrap fix takes on %d of the %d affected findings: its rules fix %d (configuration and dependency files), its model can propose %d code changes for review, and %d stored-data and certificate findings get a runbook.", f.Total(), rep.Affected, f.Rules, f.Model, f.Runbook))
		if rep.WithFix {
			n = append(n, fmt.Sprintf("Estimates assume rewrap fix: work its rules fully cover takes %g to %g days, for review, merge and deployment.", fixEffort[0], fixEffort[1]))
		} else if f.Rules > 0 {
			n = append(n, "Run the drill again with --with-fix to see the time with rewrap fix doing the rule-based changes.")
		}
	}
	if rep.Unknown > 0 {
		n = append(n, fmt.Sprintf("%d affected findings have no estimate: each needs someone to look, or a supplier to commit to a date.", rep.Unknown))
	}
	return n
}

// annotate labels each kept finding with the drill's answer for it.
func annotate(rep *Report, notes []annotation, issuers map[string]bool) {
	if len(notes) == 0 {
		return
	}
	items := map[itemKey]Item{}
	for _, it := range rep.Items {
		items[itemKey{system: it.System, path: it.Path, ca: it.CA}] = it
	}
	for _, n := range notes {
		k := n.key
		if k.path == Reissue && issuers[n.subject] {
			if _, ok := items[itemKey{system: k.system, path: Reissue, ca: true}]; ok {
				k.ca = true
			}
		}
		it, ok := items[k]
		if !ok {
			continue
		}
		f := &rep.Annotated[n.res].Findings[n.finding]
		labels := map[string]string{}
		for kk, v := range f.Labels {
			labels[kk] = v
		}
		labels["drill:scenario"] = rep.Scenario.ID
		labels["drill:switch_path"] = string(it.Path)
		labels["drill:stage"] = fmt.Sprint(it.Stage)
		if it.System != "" {
			labels["drill:system"] = it.System
		}
		if it.Unknown {
			labels["drill:done_by_days"] = "unknown"
		} else {
			labels["drill:done_by_days"] = days(it.End)
		}
		f.Labels = labels
	}
}
