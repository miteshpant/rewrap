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
	"container/heap"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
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
	ID    string `json:"id"`
	Name  string `json:"name"`
	Owner string `json:"owner,omitempty"`
	Team  string `json:"team,omitempty"` // support group, for routing tickets
	// BusinessUnit groups systems for access: a person can be limited to
	// the systems of some business units.
	BusinessUnit   string `json:"business_unit,omitempty"`
	Classification string `json:"classification,omitempty"` // public, internal, confidential, restricted
	SecrecyYears   int    `json:"secrecy_years,omitempty"`  // how long the data must stay secret; default from classification
	Exposure       string `json:"exposure,omitempty"`       // internet, third-party, backup, internal
	// Patterns are location prefixes, globs with * and ?, "host:NAME" (a
	// machine: network locations on it and files an agent on it scanned)
	// or "bucket:NAME" (an S3 bucket).
	Patterns []string `json:"patterns"`
	Source   string   `json:"source,omitempty"` // where the system came from, e.g. "import: cmdb.csv"
	// Federal reporting (OMB M-23-02 / M-26-15 inventories), usually from
	// the CMDB: the system's FISMA identifier, its FIPS 199 impact level
	// (low, moderate, high), whether it is a High Value Asset ("yes"/"no"),
	// where it runs, and its operating system.
	FISMAID string `json:"fisma_id,omitempty"`
	FIPS199 string `json:"fips199,omitempty"`
	HVA     string `json:"hva,omitempty"`
	Hosting string `json:"hosting,omitempty"`
	OS      string `json:"os,omitempty"`
	// PQCSupport says whether the system can support post-quantum or hybrid
	// cryptography ("yes"/"no"), usually from the CMDB; "no" flags it for
	// replacement in the federal migration plan (OMB M-26-15).
	PQCSupport string `json:"pqc_support,omitempty"`
	TargetDate string `json:"target_date,omitempty"` // YYYY-MM-DD: migration milestone
	// MinPQShare is the post-quantum share of real connections, in percent,
	// this application's services should reach (traffic logs); it
	// overrides the plan's traffic_min_share. 0: the plan's.
	MinPQShare float64 `json:"min_pq_share,omitempty"`
	// Platform marks a shared component or platform team (a shared host, a
	// common library): when its patterns match a place as well as another
	// system's do, it owns the fix and the other systems see it as shared.
	Platform bool   `json:"platform,omitempty"`
	Notes    string `json:"notes,omitempty"`
}

// secrecy returns the system's secrecy horizon in years. A system with
// neither a classification nor secrecy_years is assumed to need the same
// horizon as a finding outside every system: being listed must never make
// data look less sensitive than being unknown.
func (s *System) secrecy() int {
	if s.SecrecyYears > 0 {
		return s.SecrecyYears
	}
	if s.Classification == "" {
		return defaultSecrecy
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

// Vendor statuses: what the supplier has told you about post-quantum support.
var vendorStatuses = map[string]bool{"unknown": true, "no-plan": true, "planned": true, "available": true, "deployed": true}

// Vendor is a supplier whose products contain cryptography you cannot change
// yourself.
type Vendor struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Contact      string   `json:"contact,omitempty"`
	Products     []string `json:"products,omitempty"`
	Patterns     []string `json:"patterns,omitempty"` // locations of their software; findings imported with --vendor <id> match too
	Status       string   `json:"status"`             // unknown, no-plan, planned, available, deployed
	Roadmap      string   `json:"roadmap,omitempty"`  // what they committed to
	Evidence     string   `json:"evidence,omitempty"` // link or reference to their statement, CBOM or test
	DueDate      string   `json:"due_date,omitempty"` // when they committed to deliver
	LastReviewed string   `json:"last_reviewed,omitempty"`
}

// Config holds the planning inputs maintained by people.
type Config struct {
	Organization string      `json:"organization,omitempty"`
	Systems      []System    `json:"systems"`
	Exceptions   []Exception `json:"exceptions,omitempty"`
	Vendors      []Vendor    `json:"vendors,omitempty"`
	// TrafficMinShare is the post-quantum share of real connections, in
	// percent, every application should reach; an application below it
	// gets a ticket even with no findings. 0: no target.
	TrafficMinShare float64 `json:"traffic_min_share,omitempty"`
}

const dateLayout = "2006-01-02"

func validDate(s string) bool {
	_, err := time.Parse(dateLayout, s)
	return err == nil
}

// Validate checks a configuration and reports every problem found.
func (c *Config) Validate() error {
	var errs []error
	if !(c.TrafficMinShare >= 0 && c.TrafficMinShare <= 100) { // NaN fails too (review HR-12)
		errs = append(errs, fmt.Errorf("traffic_min_share: %g is not a percent from 0 to 100", c.TrafficMinShare))
	}
	ids := map[string]bool{}
	for i, s := range c.Systems {
		where := fmt.Sprintf("systems[%d] (%s)", i, s.ID)
		if !(s.MinPQShare >= 0 && s.MinPQShare <= 100) {
			errs = append(errs, fmt.Errorf("%s: min_pq_share: %g is not a percent from 0 to 100", where, s.MinPQShare))
		}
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
		for _, p := range s.Patterns {
			if k, name, ok := strings.Cut(p, ":"); ok && (k == "host" || k == "bucket") && strings.Trim(name, "*?.- ") == "" {
				errs = append(errs, fmt.Errorf("%s: pattern %q needs a name, not only wildcards", where, p))
			} else if everything(p) {
				errs = append(errs, fmt.Errorf("%s: pattern %q would claim every finding; name the system's hosts, buckets or folders", where, p))
			}
		}
		if _, ok := classifications[s.Classification]; !ok {
			errs = append(errs, fmt.Errorf("%s: classification %q must be public, internal, confidential or restricted", where, s.Classification))
		}
		if _, ok := exposures[s.Exposure]; !ok {
			errs = append(errs, fmt.Errorf("%s: exposure %q must be internet, third-party, backup or internal", where, s.Exposure))
		}
		if s.FIPS199 != "" && s.FIPS199 != "low" && s.FIPS199 != "moderate" && s.FIPS199 != "high" {
			errs = append(errs, fmt.Errorf("%s: fips199 %q must be low, moderate or high", where, s.FIPS199))
		}
		if s.PQCSupport != "" && s.PQCSupport != "yes" && s.PQCSupport != "no" {
			errs = append(errs, fmt.Errorf("%s: pqc_support %q must be yes or no", where, s.PQCSupport))
		}
		if s.HVA != "" && s.HVA != "yes" && s.HVA != "no" {
			errs = append(errs, fmt.Errorf("%s: hva %q must be yes or no", where, s.HVA))
		}
		if s.SecrecyYears < 0 || s.SecrecyYears > 100 {
			errs = append(errs, fmt.Errorf("%s: secrecy_years must be between 0 and 100", where))
		}
		if s.TargetDate != "" && !validDate(s.TargetDate) {
			errs = append(errs, fmt.Errorf("%s: target_date %q is not YYYY-MM-DD", where, s.TargetDate))
		}
	}
	vIDs := map[string]bool{}
	for i, v := range c.Vendors {
		where := fmt.Sprintf("vendors[%d] (%s)", i, v.ID)
		if v.ID == "" || v.Name == "" {
			errs = append(errs, fmt.Errorf("%s: id and name are required", where))
		}
		if vIDs[v.ID] {
			errs = append(errs, fmt.Errorf("%s: duplicate id", where))
		}
		vIDs[v.ID] = true
		if !vendorStatuses[v.Status] {
			errs = append(errs, fmt.Errorf("%s: status %q must be unknown, no-plan, planned, available or deployed", where, v.Status))
		}
		for _, d := range []string{v.DueDate, v.LastReviewed} {
			if d != "" && !validDate(d) {
				errs = append(errs, fmt.Errorf("%s: date %q is not YYYY-MM-DD", where, d))
			}
		}
	}
	exIDs := map[string]bool{}
	maxExpiry := time.Now().UTC().AddDate(1, 0, 1).Format(dateLayout)
	for i, e := range c.Exceptions {
		where := fmt.Sprintf("exceptions[%d] (%s)", i, e.ID)
		if blanket(e.Pattern) {
			errs = append(errs, fmt.Errorf("%s: pattern %q would cover everything, or a whole top folder or kind of place; name the specific location the risk was accepted for", where, e.Pattern))
		}
		if validDate(e.Expires) && e.Expires > maxExpiry {
			errs = append(errs, fmt.Errorf("%s: expires %s is more than a year away; accepted risks must be reviewed at least yearly", where, e.Expires))
		}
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

// blanket reports whether an exception pattern would cover everything or
// far more than one place: empty, only wildcards and separators, a bare
// scheme or kind ("s3://", "tls:", "host:*"), or a local path with a
// wildcard in its top folder ("/*", "/tmp*", "C:\\*").
func blanket(p string) bool { return wide(p, false) }

// everything reports whether a system pattern would match every finding:
// empty, or only wildcards and separators ("*", "/", "**"). A system may
// claim a whole kind of place ("tls://": the team that owns every network
// endpoint) or a whole top folder ("/data*"); no system may claim
// everything.
func everything(p string) bool {
	rest := strings.TrimSpace(p)
	if after, ok := strings.CutPrefix(rest, "file://"); ok {
		rest = after // every local file is everything a folder scan finds
	} else if i := strings.Index(rest, ":"); i >= 2 && isWord(rest[:i]) {
		return false // a whole kind of place: tls://, s3://, tls:
	}
	return strings.Trim(rest, "*?/\\.- ") == ""
}

func wide(p string, onlyFolders bool) bool {
	rest := strings.TrimSpace(p)
	local := true
	if i := strings.Index(rest, "://"); i >= 0 {
		rest, local = rest[i+3:], false
	} else if k, v, ok := strings.Cut(rest, ":"); ok && len(k) >= 2 && isWord(k) {
		rest, local = v, false // tls:, host:NAME, bucket:NAME
	} else if len(rest) >= 2 && rest[1] == ':' && isWord(rest[:1]) {
		rest = rest[2:] // a Windows drive
	}
	if strings.Trim(rest, "*?/\\.- ") == "" {
		return true
	}
	if local && !onlyFolders {
		top := strings.TrimLeft(rest, "/\\")
		if i := strings.IndexAny(top, "/\\"); i >= 0 {
			top = top[:i]
		}
		return strings.ContainsAny(top, "*?")
	}
	return false
}

func isWord(s string) bool {
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '+' || r == '-' || r == '.') {
			return false
		}
	}
	return s != ""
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
// the match is (longer patterns win). A pattern without * or ? is a prefix
// that ends at a separator: /srv/payroll claims /srv/payroll and
// /srv/payroll/keys.pem, never /srv/payroll-archive (QA SRV-1).
func matches(pattern, loc string) (bool, int) {
	if !strings.ContainsAny(pattern, "*?") {
		return prefixAtBoundary(loc, pattern), len(pattern)
	}
	re := globRegexp(pattern)
	return re != nil && re.MatchString(loc), len(pattern)
}

// globs caches compiled glob patterns: a plan matches every finding
// against every pattern, and compiling each time made globs about 70
// times slower than prefixes. Patterns come from the planning file, so
// the cache stays small; past maxGlobs entries, patterns are compiled
// without being kept.
var (
	globs     sync.Map // pattern → *regexp.Regexp
	globCount atomic.Int64
)

const maxGlobs = 100000

func globRegexp(pattern string) *regexp.Regexp {
	if re, ok := globs.Load(pattern); ok {
		return re.(*regexp.Regexp)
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
	re, err := regexp.Compile(b.String())
	if err != nil {
		return nil
	}
	if globCount.Load() < maxGlobs {
		if _, loaded := globs.LoadOrStore(pattern, re); !loaded {
			globCount.Add(1)
		}
	}
	return re
}

// prefixAtBoundary reports whether loc is prefix, or starts with it and
// goes on with a separator: a path or URL segment (/ or \), a port (:), an
// archive entry (!), a query or fragment (? #). A prefix that itself ends
// with a separator needs nothing more.
func prefixAtBoundary(loc, prefix string) bool {
	if !strings.HasPrefix(loc, prefix) {
		return false
	}
	if len(loc) == len(prefix) || prefix == "" {
		return true
	}
	const seps = "/\\:!?#"
	return strings.IndexByte(seps, prefix[len(prefix)-1]) >= 0 || strings.IndexByte(seps, loc[len(prefix)]) >= 0
}

// Match returns the system a location belongs to (most specific pattern
// wins), or nil.
func Match(loc string, systems []System) *System { return MatchOn(loc, "", systems) }

// MatchOn is Match for a finding from a scan run on host (see scan.Result's
// Host): host: patterns also match local paths scanned there.
func MatchOn(loc, host string, systems []System) *System {
	m := MatchAllOn(loc, host, systems)
	return m.System
}

// Matched is where a location belongs: the system accountable for it and,
// when several systems claim it equally (two applications on one host, a
// library every service uses), the others that share it.
type Matched struct {
	System *System
	Shared []*System
	// Decided is false when systems tie and none is marked Platform: the
	// accountable one is then simply the first by ID, which a person should
	// confirm.
	Decided bool
}

// MatchAllOn returns every system that claims a location with the most
// specific pattern. Of several, a Platform system is accountable; otherwise
// the first by ID, and the tie is reported as undecided.
func MatchAllOn(loc, host string, systems []System) Matched {
	var tied []*System
	bestLen := -1
	for i := range systems {
		n := -1
		for _, p := range systems[i].Patterns {
			if ok, l := matchesOn(p, loc, host); ok && l > n {
				n = l
			}
		}
		switch {
		case n < 0:
		case n > bestLen:
			tied, bestLen = []*System{&systems[i]}, n
		case n == bestLen:
			tied = append(tied, &systems[i])
		}
	}
	if len(tied) == 0 {
		return Matched{Decided: true}
	}
	if len(tied) == 1 {
		return Matched{System: tied[0], Decided: true}
	}
	sort.SliceStable(tied, func(i, j int) bool { return tied[i].ID < tied[j].ID })
	lead, decided := 0, false
	for i, t := range tied {
		if t.Platform {
			lead, decided = i, true
			break
		}
	}
	m := Matched{System: tied[lead], Decided: decided}
	for i, t := range tied {
		if i != lead {
			m.Shared = append(m.Shared, t)
		}
	}
	return m
}

// MatchPattern reports whether a planning-file pattern (a location prefix,
// a glob, host:NAME or bucket:NAME) matches a finding's location; host is
// the machine that scanned it, or "".
func MatchPattern(pattern, loc, host string) bool {
	ok, _ := matchesOn(pattern, loc, host)
	return ok
}

// MatchVendor returns the vendor a finding belongs to, or nil: by the
// vendor label an imported CBOM sets, else by the vendor's patterns.
func MatchVendor(f scan.Finding, vendors []Vendor) *Vendor { return matchVendor(f, vendors) }

// matchesOn extends matches with host: and bucket: patterns.
func matchesOn(pattern, loc, host string) (bool, int) {
	switch {
	case strings.HasPrefix(pattern, "host:"):
		name := strings.ToLower(strings.TrimSpace(pattern[len("host:"):]))
		h := locationHost(loc)
		if h == "" && !strings.Contains(loc, "://") {
			h = strings.ToLower(host) // a local path: the scanning machine
		}
		return h != "" && hostMatches(name, h), len(pattern)
	case strings.HasPrefix(pattern, "bucket:"):
		name := strings.TrimSpace(pattern[len("bucket:"):])
		b, ok := strings.CutPrefix(loc, "s3://")
		if !ok {
			return false, 0
		}
		b, _, _ = strings.Cut(b, "/")
		ok, _ = matches(name, b)
		if !strings.ContainsAny(name, "*?") {
			ok = b == name
		}
		return ok, len(pattern)
	}
	return matches(pattern, loc)
}

// locationHost is the lower-case host of a network location
// (tls://h:443, ssh://u@h, postgres://u@h:5432/db), or "".
func locationHost(loc string) string {
	scheme, rest, ok := strings.Cut(loc, "://")
	if !ok || scheme == "s3" || scheme == "sqlite" || scheme == "file" {
		return ""
	}
	rest, _, _ = strings.Cut(rest, "/")
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		rest = rest[i+1:]
	}
	if strings.HasPrefix(rest, "[") { // [ipv6]:port
		if j := strings.Index(rest, "]"); j > 0 {
			return strings.ToLower(rest[1:j])
		}
	}
	if h, _, ok := strings.Cut(rest, ":"); ok {
		rest = h
	}
	return strings.ToLower(rest)
}

// hostMatches compares a CMDB name with a host: exactly, by glob, or as the
// short name of a fully qualified one (db01 matches db01.corp.example.com).
func hostMatches(name, host string) bool {
	if strings.ContainsAny(name, "*?") {
		ok, _ := matches(name, host)
		return ok
	}
	return host == name || strings.HasPrefix(host, name+".") || strings.HasPrefix(name, host+".")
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
//	effort           3-15  quick wins first: RWP upgrade > re-encrypt with another key > manual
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
		if sys.Classification == "" && sys.SecrecyYears == 0 {
			why = fmt.Sprintf("unclassified; assumed %d years", years)
		}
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
		eff, ew = 15, "quick win: RWP upgrade with rewrap migrate, no other key or downtime"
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

// placeholderOwners are values exports use for "nobody yet".
var placeholderOwners = map[string]bool{"tbd": true, "tba": true, "tbc": true, "unknown": true, "n/a": true, "na": true, "none": true,
	"-": true, "--": true, "?": true, "todo": true, "unassigned": true, "nobody": true, "null": true, "nil": true}

// RealOwner reports whether an owner names someone: not empty and not a
// placeholder such as "TBD", "n/a" or "unknown". Only a real owner counts
// towards owner coverage.
func RealOwner(o string) bool {
	o = strings.ToLower(strings.TrimSpace(o))
	return o != "" && !placeholderOwners[strings.Trim(o, " .")]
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
	Vendor    string       `json:"vendor,omitempty"`
	// SharedWith lists the other systems that claim this place as strongly
	// as System does; System is accountable for the fix.
	SharedWith []string `json:"shared_with,omitempty"`
}

// VendorStatus is a supplier's exposure in the inventory.
type VendorStatus struct {
	Vendor   Vendor `json:"vendor"`
	Findings int    `json:"findings"`
	AtRisk   int    `json:"at_risk"`
	NoPlan   bool   `json:"no_plan"`  // status unknown or no-plan
	Overdue  bool   `json:"overdue"`  // past the committed date with findings at risk
	Mismatch bool   `json:"mismatch"` // claims deployed, but findings are quantum-vulnerable
	Stale    bool   `json:"stale"`    // not reviewed in the last year
}

// matchVendor returns the vendor a finding belongs to, or nil.
func matchVendor(f scan.Finding, vendors []Vendor) *Vendor {
	for i := range vendors {
		if f.Labels["vendor"] != "" && f.Labels["vendor"] == vendors[i].ID {
			return &vendors[i]
		}
	}
	var best *Vendor
	bestLen := -1
	for i := range vendors {
		for _, p := range vendors[i].Patterns {
			if ok, n := matches(p, f.Location); ok && n > bestLen {
				best, bestLen = &vendors[i], n
			}
		}
	}
	return best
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
	// NoEvidence is set when no finding matched the system: its patterns
	// may be wrong or it was never scanned. It is not "done".
	NoEvidence bool `json:"no_evidence"`
	// SharedAtRisk counts findings at risk in places this system shares
	// with another system that is accountable for them: not its own work,
	// but it is not finished until they are fixed.
	SharedAtRisk int `json:"shared_at_risk,omitempty"`
	// Critical counts its findings at risk whose risk is critical.
	Critical int `json:"critical"`
	// ByRisk and QuantumVulnerable count all its findings, as a scan's
	// summary does.
	ByRisk            map[string]int `json:"by_risk,omitempty"`
	TestCode          map[string]int `json:"test_code_by_risk,omitempty"` // in ByRisk too; not scored (SCF-16)
	QuantumVulnerable int            `json:"quantum_vulnerable"`
	// UnscannedCount counts the system's patterns (its hosts, buckets
	// and folders) that no complete scan covers: never scanned, not in
	// the scans given, or scanned with errors. Unscanned lists the first
	// of them. While any remain the system is not shown as finished: its
	// progress stays below 100% and its ticket stays open.
	UnscannedCount int      `json:"unscanned_count,omitempty"`
	Unscanned      []string `json:"unscanned,omitempty"`
}

// Totals summarize the plan.
type Totals struct {
	Findings   int `json:"findings"`
	AtRisk     int `json:"at_risk"`
	Ready      int `json:"ready"`
	Excepted   int `json:"excepted"`
	Unassigned int `json:"unassigned"` // at-risk findings outside any system
	// Owned counts at-risk findings in a system that has an owner, and
	// OwnerCoverage is their share of all at-risk findings (percent).
	Owned         int  `json:"owned"`
	OwnerCoverage int  `json:"owner_coverage"`
	Overdue       int  `json:"overdue_systems"`
	Progress      int  `json:"progress"`
	NoEvidence    bool `json:"no_evidence"` // nothing was found at all
	// VendorsWithoutPlan counts suppliers with findings at risk and no
	// stated post-quantum plan.
	VendorsWithoutPlan int `json:"vendors_without_plan"`
	// IncompleteScans counts scans that could not read everything (read
	// errors, unreachable places, a truncated scan); SystemsUnscanned
	// counts systems with a place no complete scan covers. While either
	// is above zero, progress stays below 100%.
	IncompleteScans  int `json:"incomplete_scans,omitempty"`
	SystemsUnscanned int `json:"systems_unscanned,omitempty"`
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
	Vendors           []VendorStatus `json:"vendors,omitempty"`
	// Unowned groups at-risk findings no system claims, by host, bucket or
	// top folder, largest first: the gaps to fill in the CMDB.
	Unowned []Gap `json:"unowned,omitempty"`
	// Shared lists places several systems claim equally, with the one
	// accountable for their findings at risk.
	Shared []SharedPlace `json:"shared,omitempty"`
	// ItemsTotal counts every item; Items lists them all unless
	// ItemsLimited is set, when it lists the highest priority ones only.
	ItemsTotal   int  `json:"items_total"`
	ItemsLimited bool `json:"items_limited,omitempty"`
	// Traffic is what traffic logs say about real connections (set by the
	// control plane when it has read any): the post-quantum share overall
	// and per application.
	Traffic *TrafficSummary `json:"traffic,omitempty"`

	// What was scanned, for PlaceRescanned.
	places map[string]uint8 // place (as in Unowned) → evidence bits
	scans  []scannedRoot
}

// Evidence bits: a complete scan saw the place, an incomplete one did.
const (
	seenComplete   uint8 = 1
	seenIncomplete uint8 = 2
)

// scannedRoot is where one scan looked.
type scannedRoot struct {
	source, host string
	complete     bool
}

// Complete reports whether a scan read everything it was pointed at: its
// assessment is complete, or (for scans saved before assessments) it
// lists no errors and was not truncated. An incomplete scan is no
// evidence that something was fixed.
func Complete(r *scan.Result) bool {
	switch r.Assessment {
	case scan.AssessmentComplete:
		return !r.Truncated
	case "":
		return r.Summary.Errors == 0 && len(r.ErrorList) == 0 && !r.Truncated
	}
	return false
}

// PlaceRescanned reports whether a place (host:NAME, bucket:NAME or a
// folder, as in Unowned) was covered by the plan's scans, and only by
// complete ones: positive evidence that what is no longer reported there
// was fixed, not missed.
func (p *Plan) PlaceRescanned(place string) bool {
	bits := p.places[place]
	for _, sc := range p.scans {
		if rootCovers(sc, place) {
			if sc.complete {
				bits |= seenComplete
			} else {
				bits |= seenIncomplete
			}
		}
	}
	return bits == seenComplete
}

// rootHost is the machine a scan looked at: the host of a network
// location, or the scanning machine of a local path.
func rootHost(sc scannedRoot) string {
	if h := locationHost(sc.source); h != "" {
		return h
	}
	if !strings.Contains(sc.source, "://") {
		return strings.ToLower(sc.host)
	}
	return ""
}

// firstLabel is a host name up to its first dot: names that hostMatches
// pairs share it.
func firstLabel(h string) string {
	l, _, _ := strings.Cut(h, ".")
	return l
}

// rootCovers reports whether a scan's root holds a place.
func rootCovers(sc scannedRoot, place string) bool {
	if gapKey(sc.source, sc.host) == place {
		return true
	}
	if k, name, ok := strings.Cut(place, ":"); ok && (k == "host" || k == "bucket") {
		if k == "host" {
			h := locationHost(sc.source)
			if h == "" && !strings.Contains(sc.source, "://") {
				h = strings.ToLower(sc.host)
			}
			return h != "" && h == name
		}
		b, ok := strings.CutPrefix(sc.source, "s3://")
		b, _, _ = strings.Cut(b, "/")
		return ok && b == name
	}
	// A folder: inside the scanned folder.
	return !strings.Contains(sc.source, "://") && prefixAtBoundary(place, strings.TrimRight(sc.source, "/\\"))
}

// patternCoversRoot reports whether a scan looked at a system's pattern:
// the scan's root is inside the pattern's place, or the pattern's place
// is inside the scan's root.
func patternCoversRoot(pattern string, sc scannedRoot) bool {
	if ok, _ := matchesOn(pattern, sc.source, sc.host); ok {
		return true
	}
	if strings.HasPrefix(pattern, "host:") || strings.HasPrefix(pattern, "bucket:") {
		return false
	}
	lit := pattern
	if i := strings.IndexAny(lit, "*?"); i >= 0 {
		lit = lit[:i]
	}
	root := strings.TrimRight(sc.source, "/\\")
	return root != "" && lit != "" && prefixAtBoundary(lit, root)
}

// BuildOptions tune BuildSeq.
type BuildOptions struct {
	// MaxItems keeps only the highest priority items (0: keep all). The
	// totals, systems and top risks still count every finding, so a plan
	// over millions of findings fits in memory.
	MaxItems int
	// OnItem, when set, receives every item as it is built, with the place
	// an unowned one is grouped under (as in Unowned). It lets callers that
	// need every item (ticket sync) stream them instead of keeping the
	// plan's full item list.
	OnItem func(it Item, place string)
}

// SharedPlace is a place several systems claim equally.
type SharedPlace struct {
	Where       string   `json:"where"` // host:NAME, bucket:NAME or a folder
	Accountable string   `json:"accountable"`
	Owner       string   `json:"owner,omitempty"`
	Systems     []string `json:"systems"` // every system that claims it, accountable first
	// Decided is false when no system is marked as the platform owner, so
	// the accountable one was chosen by name: confirm it, or mark one.
	Decided bool   `json:"decided"`
	AtRisk  int    `json:"at_risk"`
	Example string `json:"example"`
}

// Gap is a place with at-risk findings and no owner.
type Gap struct {
	Where    string `json:"where"` // host:NAME, bucket:NAME or a folder
	Findings int    `json:"findings"`
	Example  string `json:"example"`
}

// gapKey names where an unowned finding lives, as a pattern that would
// claim it.
// GapKey names the place an unowned finding is grouped under, as in
// Plan.Unowned: host:NAME, bucket:NAME, or a local folder. host is the
// scanning machine of a local path, if known.
func GapKey(loc, host string) string { return gapKey(loc, host) }

func gapKey(loc, host string) string {
	if h := locationHost(loc); h != "" {
		return "host:" + h
	}
	if b, ok := strings.CutPrefix(loc, "s3://"); ok {
		b, _, _ = strings.Cut(b, "/")
		return "bucket:" + b
	}
	if host != "" && !strings.Contains(loc, "://") {
		return "host:" + strings.ToLower(host)
	}
	return localGap(loc)
}

// localGap groups a local path from a CLI scan by its first two folders
// (/srv/payments), which name an application on a server. Under a home or
// temporary folder those two say only whose machine it is (/Users/ana,
// /tmp/x), so the grouping goes as deep as the project there:
// /Users/ana/projects/api, /tmp/build/app. Windows paths are read with
// either separator (C:\Users\ana\src\api is C:/Users/ana/src/api). The
// file itself, and what is inside an archive (a.zip!b), are never part of
// the group.
func localGap(loc string) string {
	p, drive := loc, ""
	if len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		p = strings.ReplaceAll(p, "\\", "/")
		drive, p = p[:2], p[2:]
	}
	if i := strings.IndexByte(p, '!'); i >= 0 {
		p = p[:i]
	}
	parts := strings.Split(strings.Trim(p, "/"), "/")
	if len(parts) < 2 {
		return loc
	}
	at := func(i int, s string) bool { return len(parts) > i && strings.EqualFold(parts[i], s) }
	n := 2
	switch {
	case at(0, "Users") || at(0, "home"): // /Users/ana/projects/api
		n = 4
	case at(0, "tmp"): // /tmp/build/app
		n = 3
	case at(0, "var") && at(1, "tmp"), at(0, "private") && at(1, "tmp"):
		n = 4
	case at(0, "var") && at(1, "folders"): // macOS: /var/folders/xx/yyyy/T/dir
		n = 6
	case at(0, "private") && at(1, "var") && at(2, "folders"):
		n = 7
	}
	if n > 2 {
		// Folders only, never the file; and no shallower than before.
		n = max(2, min(n, len(parts)-1))
	}
	return drive + "/" + strings.Join(parts[:n], "/")
}

// TopN is the number of top risks listed.
const TopN = 10

// maxUnscannedListed is how many unscanned patterns a system lists;
// maxPlaces bounds the places remembered for PlaceRescanned.
const (
	maxUnscannedListed = 20
	maxPlaces          = 1 << 20
)

func ready(f scan.Finding) bool { return f.Risk == algo.RiskNone && !f.QuantumVulnerable }

// Build scores all findings and computes progress per system.
func Build(results []*scan.Result, systems []System, exceptions []Exception, now time.Time, vendors ...Vendor) *Plan {
	return BuildSeq(slices.Values(results), systems, exceptions, now, BuildOptions{}, vendors...)
}

// BuildSeq is Build over results read one at a time, so the caller need
// not hold every scan in memory.
func BuildSeq(results iter.Seq[*scan.Result], systems []System, exceptions []Exception, now time.Time, o BuildOptions, vendors ...Vendor) *Plan {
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
	vstat := map[string]*VendorStatus{}
	for _, v := range vendors {
		vstat[v.ID] = &VendorStatus{Vendor: v}
	}
	status := map[string]*SystemStatus{}
	for _, s := range systems {
		status[s.ID] = &SystemStatus{System: s}
	}
	gaps := map[string]*Gap{}
	shared := map[string]*SharedPlace{}
	sharedSeen := map[string]bool{} // systems that share a scanned place

	kept := &itemHeap{}
	top := &itemHeap{}
	seq := 0
	// Evidence per system pattern: which were covered by a complete scan,
	// which by an incomplete one.
	evidence := make([][]uint8, len(systems))
	for i := range systems {
		evidence[i] = make([]uint8, len(systems[i].Patterns))
	}
	sysIndex := make(map[string]int, len(systems))
	for i := range systems {
		sysIndex[systems[i].ID] = i
	}
	p.places = map[string]uint8{}
	// Patterns by kind, so each scan is checked against the few host
	// patterns that can name its machine, not against every pattern.
	type patRef struct {
		si, pi int
		name   string
	}
	hostPats := map[string][]patRef{} // first label of a plain host: name → patterns
	var otherPats []patRef
	for si := range systems {
		for pi, pat := range systems[si].Patterns {
			if name, ok := strings.CutPrefix(pat, "host:"); ok && !strings.ContainsAny(name, "*?") {
				name = strings.ToLower(strings.TrimSpace(name))
				hostPats[firstLabel(name)] = append(hostPats[firstLabel(name)], patRef{si, pi, name})
				continue
			}
			otherPats = append(otherPats, patRef{si: si, pi: pi})
		}
	}
	// unmarked counts, per system and bit, the patterns not yet marked, so
	// a system whose every pattern is covered costs nothing more.
	unmarked := make([][3]int, len(systems))
	for i := range systems {
		n := len(systems[i].Patterns)
		unmarked[i] = [3]int{0, n, n}
	}
	set := func(si, pi int, bit uint8) {
		if evidence[si][pi]&bit == 0 {
			evidence[si][pi] |= bit
			unmarked[si][bit]--
		}
	}
	mark := func(si int, loc, host string, bit uint8) {
		if unmarked[si][bit] == 0 {
			return
		}
		for pi, pat := range systems[si].Patterns {
			if evidence[si][pi]&bit == 0 && MatchPattern(pat, loc, host) {
				set(si, pi, bit)
			}
		}
	}
	for r := range results {
		complete := Complete(r)
		bit := seenComplete
		if !complete {
			bit = seenIncomplete
			p.Totals.IncompleteScans++
		}
		root := scannedRoot{source: r.Source, host: r.Host, complete: complete}
		p.scans = append(p.scans, root)
		if h := rootHost(root); h != "" {
			for _, sp := range hostPats[firstLabel(h)] {
				if evidence[sp.si][sp.pi]&bit == 0 && hostMatches(sp.name, h) {
					set(sp.si, sp.pi, bit)
				}
			}
		}
		for _, sp := range otherPats {
			if evidence[sp.si][sp.pi]&bit == 0 && patternCoversRoot(systems[sp.si].Patterns[sp.pi], root) {
				set(sp.si, sp.pi, bit)
			}
		}
		for _, f := range r.Findings {
			m := MatchAllOn(f.Location, r.Host, systems)
			sys := m.System
			if len(p.places) < maxPlaces {
				p.places[gapKey(f.Location, r.Host)] |= bit
			}
			if sys != nil {
				mark(sysIndex[sys.ID], f.Location, r.Host, bit)
				for _, o := range m.Shared {
					mark(sysIndex[o.ID], f.Location, r.Host, bit)
				}
			}
			it := Item{Finding: f, Priority: Score(f, sys)}
			var st *SystemStatus
			if sys != nil {
				it.System, it.Owner = sys.ID, sys.Owner
				st = status[sys.ID]
				st.Findings++
				if st.ByRisk == nil {
					st.ByRisk = map[string]int{}
				}
				st.ByRisk[f.Risk.String()]++
				if scan.IsTestCode(f, r.Source) {
					if st.TestCode == nil {
						st.TestCode = map[string]int{}
					}
					st.TestCode[f.Risk.String()]++
				}
				if f.QuantumVulnerable {
					st.QuantumVulnerable++
				}
				for _, o := range m.Shared {
					it.SharedWith = append(it.SharedWith, o.ID)
					sharedSeen[o.ID] = true
				}
			}
			for _, e := range active {
				if ok, _ := matchesOn(e.Pattern, f.Location, r.Host); ok && !ready(f) {
					it.Exception = e.ID
					break
				}
			}
			var vs *VendorStatus
			if v := matchVendor(f, vendors); v != nil {
				it.Vendor = v.ID
				vs = vstat[v.ID]
				vs.Findings++
				if !ready(f) && it.Exception == "" {
					vs.AtRisk++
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
				if len(m.Shared) > 0 {
					k := gapKey(f.Location, r.Host)
					sp := shared[k]
					if sp == nil {
						sp = &SharedPlace{Where: k, Accountable: sys.ID, Owner: sys.Owner, Systems: []string{sys.ID}, Decided: m.Decided, Example: f.Location}
						for _, o := range m.Shared {
							sp.Systems = append(sp.Systems, o.ID)
						}
						shared[k] = sp
					}
					sp.AtRisk++
					for _, o := range m.Shared {
						status[o.ID].SharedAtRisk++
					}
				}
				if st != nil {
					st.AtRisk++
					if f.Risk == algo.RiskCritical {
						st.Critical++
					}
					st.TopScore = max(st.TopScore, it.Priority.Score)
					if RealOwner(sys.Owner) {
						p.Totals.Owned++
					}
				} else {
					p.Totals.Unassigned++
					k := gapKey(f.Location, r.Host)
					if gaps[k] == nil {
						gaps[k] = &Gap{Where: k, Example: f.Location}
					}
					gaps[k].Findings++
				}
			}
			seq++
			p.ItemsTotal++
			if o.OnItem != nil {
				o.OnItem(it, gapKey(f.Location, r.Host))
			}
			ranked := rankedItem{it, seq}
			if o.MaxItems <= 0 {
				p.Items = append(p.Items, it)
			} else {
				kept.keep(ranked, o.MaxItems)
			}
			if it.Exception == "" && !ready(f) {
				top.keep(ranked, TopN)
			}
		}
	}
	if o.MaxItems > 0 {
		p.Items = kept.sorted()
		p.ItemsLimited = p.ItemsTotal > len(p.Items)
	}
	// Accepted risks stay in the denominator: accepting a risk is not
	// migrating it.
	p.Totals.Progress = percent(p.Totals.Ready, p.Totals.Ready+p.Totals.AtRisk+p.Totals.Excepted)
	p.Totals.NoEvidence = p.Totals.Findings == 0
	p.Totals.OwnerCoverage = percent(p.Totals.Owned, p.Totals.AtRisk)
	for _, g := range gaps {
		p.Unowned = append(p.Unowned, *g)
	}
	sort.Slice(p.Unowned, func(i, j int) bool {
		if p.Unowned[i].Findings != p.Unowned[j].Findings {
			return p.Unowned[i].Findings > p.Unowned[j].Findings
		}
		return p.Unowned[i].Where < p.Unowned[j].Where
	})
	if len(p.Unowned) > 20 {
		p.Unowned = p.Unowned[:20]
	}
	for _, sp := range shared {
		p.Shared = append(p.Shared, *sp)
	}
	// Undecided ties first: they need a person.
	sort.Slice(p.Shared, func(i, j int) bool {
		a, b := p.Shared[i], p.Shared[j]
		if a.Decided != b.Decided {
			return !a.Decided
		}
		if a.AtRisk != b.AtRisk {
			return a.AtRisk > b.AtRisk
		}
		return a.Where < b.Where
	})
	for si, s := range systems {
		st := status[s.ID]
		st.Progress = percent(st.Ready, st.Ready+st.AtRisk+st.Excepted)
		st.NoEvidence = st.Findings == 0 && !sharedSeen[s.ID]
		for pi, pat := range s.Patterns {
			if evidence[si][pi] != seenComplete {
				st.UnscannedCount++
				if len(st.Unscanned) < maxUnscannedListed {
					st.Unscanned = append(st.Unscanned, pat)
				}
			}
		}
		if st.UnscannedCount > 0 {
			p.Totals.SystemsUnscanned++
			// Not every place was rescanned: what was not looked at
			// cannot count as done.
			st.Progress = min(st.Progress, 99)
		}
		// Past its target date with work left, or with no evidence it is
		// done (never scanned, or a place not rescanned completely).
		st.Overdue = s.TargetDate != "" && s.TargetDate < today && (st.AtRisk+st.Excepted > 0 || st.NoEvidence || st.UnscannedCount > 0)
		if st.Overdue {
			p.Totals.Overdue++
		}
		p.Systems = append(p.Systems, *st)
	}
	if p.Totals.IncompleteScans > 0 || p.Totals.SystemsUnscanned > 0 {
		p.Totals.Progress = min(p.Totals.Progress, 99)
	}
	yearAgo := now.UTC().AddDate(-1, 0, 0).Format(dateLayout)
	for _, v := range vendors {
		vs := vstat[v.ID]
		vs.NoPlan = v.Status == "unknown" || v.Status == "no-plan"
		vs.Overdue = vs.AtRisk > 0 && v.DueDate != "" && v.DueDate < today
		vs.Mismatch = vs.AtRisk > 0 && v.Status == "deployed"
		vs.Stale = v.LastReviewed == "" || v.LastReviewed < yearAgo
		if vs.NoPlan && vs.AtRisk > 0 {
			p.Totals.VendorsWithoutPlan++
		}
		p.Vendors = append(p.Vendors, *vs)
	}
	sort.SliceStable(p.Vendors, func(i, j int) bool { return p.Vendors[i].AtRisk > p.Vendors[j].AtRisk })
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
	p.TopRisks = append(p.TopRisks, top.sorted()...)
	return p
}

// rankedItem orders items by score, then by the order they were found, as
// a stable sort by score would.
type rankedItem struct {
	Item
	seq int
}

func (a rankedItem) before(b rankedItem) bool {
	if a.Priority.Score != b.Priority.Score {
		return a.Priority.Score > b.Priority.Score
	}
	return a.seq < b.seq
}

// itemHeap keeps the best n items seen; its root is the worst kept.
type itemHeap []rankedItem

func (h itemHeap) Len() int           { return len(h) }
func (h itemHeap) Less(i, j int) bool { return h[j].before(h[i]) }
func (h itemHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *itemHeap) Push(x any)        { *h = append(*h, x.(rankedItem)) }
func (h *itemHeap) Pop() any {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}

func (h *itemHeap) keep(it rankedItem, n int) {
	switch {
	case h.Len() < n:
		heap.Push(h, it)
	case it.before((*h)[0]):
		(*h)[0] = it
		heap.Fix(h, 0)
	}
}

// sorted returns the kept items, best first.
func (h *itemHeap) sorted() []Item {
	rs := append([]rankedItem(nil), *h...)
	sort.Slice(rs, func(i, j int) bool { return rs[i].before(rs[j]) })
	out := make([]Item, len(rs))
	for i, r := range rs {
		out[i] = r.Item
	}
	return out
}

func percent(n, d int) int {
	if d == 0 {
		return 0 // no evidence is not progress
	}
	return n * 100 / d
}

// LoadConfig parses a planning file that already exists: a saved one, or
// one on disk. Patterns this version refuses but earlier ones accepted (an
// exception covering everything or a whole top folder, a system pattern
// claiming every finding) are left out, each named in the warnings, so the
// rest of the file still applies. Leaving out an exception can only show
// more findings, never fewer. New files and saves use ParseConfig, which
// refuses them.
func LoadConfig(b []byte) (*Config, []string, error) {
	c, err := ParseConfig(b)
	if err == nil {
		return c, nil, nil
	}
	var loose Config
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(&loose) != nil {
		return nil, nil, err
	}
	var warn []string
	var ex []Exception
	for _, e := range loose.Exceptions {
		complete := e.ID != "" && e.Reason != "" && e.Approver != "" && validDate(e.Expires)
		if blanket(e.Pattern) && complete {
			warn = append(warn, fmt.Sprintf("exception %s (%q) is left out: it covers everything or a whole top folder; name the specific location", e.ID, e.Pattern))
			continue
		}
		ex = append(ex, e)
	}
	loose.Exceptions = ex
	var sys []System
	for _, s := range loose.Systems {
		var ps []string
		for _, p := range s.Patterns {
			if everything(p) {
				warn = append(warn, fmt.Sprintf("system %s: pattern %q is left out: it would claim every finding", s.ID, p))
				continue
			}
			ps = append(ps, p)
		}
		if len(ps) == 0 && len(s.Patterns) > 0 {
			warn = append(warn, fmt.Sprintf("system %s is left out: none of its patterns names a place", s.ID))
			continue
		}
		s.Patterns = ps
		sys = append(sys, s)
	}
	loose.Systems = sys
	if len(warn) == 0 || loose.Validate() != nil {
		return nil, nil, err
	}
	return &loose, warn, nil
}
