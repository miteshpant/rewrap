package scan

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/store"
)

// RunOptions configures a scan over a store.
type RunOptions struct {
	Options
	Workers    int       // concurrent readers (default 8)
	MaxObjects int       // stop after this many objects (0 = no limit)
	MinRisk    algo.Risk // only list findings at or above this risk (all are counted)
	Progress   func(scanned int)
}

// Summary aggregates a scan.
type Summary struct {
	Objects           int            `json:"objects"`
	Bytes             int64          `json:"bytes"`
	Findings          int            `json:"findings"`
	QuantumVulnerable int            `json:"quantum_vulnerable"`
	ByRisk            map[string]int `json:"by_risk"`
	ByFormat          map[string]int `json:"by_format"`
	ByMigrate         map[string]int `json:"by_migrate"`
	ByStorageSSE      map[string]int `json:"by_storage_sse,omitempty"`
	Errors            int            `json:"errors"`
	// Incomplete counts objects read only in part: a file or archive past
	// a size or depth limit (Result.Skipped says which, and why).
	Incomplete int `json:"incomplete,omitempty"`
	// TestCode counts, by risk, the findings in test code (also counted in
	// ByRisk). They are listed, since test keys leak and get copied, but
	// left out of the score (review SCF-16).
	TestCode map[string]int `json:"test_code_by_risk,omitempty"`
}

// IsTestCode reports whether a finding is source code in a test: labelled so
// by the scanner, a source code finding, at a test path inside the scanned
// root. The label alone, which an uploaded scan could set on any finding to
// lift its score, is not enough; a key or certificate in a folder named
// "test" (which may be a production folder, /data/test-env) still counts;
// and only the path inside root is judged, so code checked out under
// /srv/ab-testing or /home/runner/work/payments-e2e is not all test code
// (review PF-4).
func IsTestCode(f Finding, root string) bool {
	return f.Labels["test_code"] == "yes" && f.Format == FormatCode && IsTestPath(insideRoot(f.Location, root))
}

// insideRoot is a location's path below root; for a location not under
// root (an archive member, a location in another form), its file name.
func insideRoot(loc, root string) string {
	l := strings.ReplaceAll(loc, `\`, "/")
	r := strings.TrimRight(strings.ReplaceAll(root, `\`, "/"), "/")
	if r != "" && strings.HasPrefix(strings.ToLower(l), strings.ToLower(r)+"/") {
		return l[len(r)+1:]
	}
	if i := strings.LastIndexByte(l, '/'); i >= 0 {
		return l[i+1:]
	}
	return l
}

// CountTest adds a finding in test code (below root) to s.TestCode.
func (s *Summary) CountTest(f Finding, root string) {
	if !IsTestCode(f, root) {
		return
	}
	if s.TestCode == nil {
		s.TestCode = map[string]int{}
	}
	s.TestCode[f.Risk.String()]++
}

// AddTest adds another summary's test-code counts to s.
func (s *Summary) AddTest(o map[string]int) {
	for k, v := range o {
		if s.TestCode == nil {
			s.TestCode = map[string]int{}
		}
		s.TestCode[k] += v
	}
}

// scored is the count of findings of a risk that enter the score: those
// not in test code.
func (s Summary) scored(risk string) int { return max(0, s.ByRisk[risk]-s.TestCode[risk]) }

// Result is the output of a scan.
type Result struct {
	Tool    string `json:"tool"`
	Version string `json:"version"`
	Source  string `json:"source"`
	// Host is the machine that ran the scan (set by agents), so local paths
	// can be matched to the host's owner. Empty for CLI scans.
	Host     string    `json:"host,omitempty"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished"`
	Options  Options   `json:"-"`
	Secrecy  int       `json:"secrecy_years"`
	Score    int       `json:"score"` // 100 = nothing at risk; 0 = severe exposure, or nothing could be assessed
	// Assessment says how complete the evidence is: complete, partial
	// (read errors or a truncated scan) or none (nothing could be read).
	Assessment string    `json:"assessment"`
	Truncated  bool      `json:"truncated,omitempty"`
	Summary    Summary   `json:"summary"`
	Findings   []Finding `json:"findings"`
	ErrorList  []string  `json:"errors,omitempty"`
	// Skipped lists what was not read in full and why (archive members
	// past a size or depth limit, the end of a very large file). Each
	// makes the assessment partial.
	Skipped []string `json:"skipped,omitempty"`
	// ExcludedDirs lists directories left out by name (.git,
	// node_modules, vendor and similar), unless --all-dirs.
	ExcludedDirs []string `json:"excluded_dirs,omitempty"`
	// TrafficCoverage is set by traffic log imports: the post-quantum share
	// of the connections seen (see TrafficCoverage).
	TrafficCoverage *TrafficCoverage `json:"traffic_coverage,omitempty"`
}

// ToolVersion is reported in scan results; the CLI overrides it.
var ToolVersion = "dev"

type errStop struct{}

func (errStop) Error() string { return "stop" }

// NewResult starts an empty result for a source.
func NewResult(source string, o Options) *Result {
	return &Result{
		Tool: "rewrap", Version: ToolVersion, Source: source, Started: time.Now().UTC(),
		Options: o, Secrecy: o.SecrecyYears,
		Summary: Summary{ByRisk: map[string]int{}, ByFormat: map[string]int{}, ByMigrate: map[string]int{}, ByStorageSSE: map[string]int{}},
	}
}

// Add counts a finding and lists it when its risk is at least minRisk.
// It is not safe for concurrent use.
func (r *Result) Add(f Finding, minRisk algo.Risk) {
	s := &r.Summary
	s.Findings++
	s.ByRisk[f.Risk.String()]++
	s.CountTest(f, r.Source)
	s.ByFormat[f.Format]++
	s.ByMigrate[f.Migrate]++
	if f.QuantumVulnerable {
		s.QuantumVulnerable++
	}
	if f.Risk >= minRisk {
		r.Findings = append(r.Findings, f)
	}
}

// AddError records a per-object error.
func (r *Result) AddError(msg string) {
	r.Summary.Errors++
	if len(r.ErrorList) < 100 {
		r.ErrorList = append(r.ErrorList, msg)
	}
}

// AddSkipped records an object read only in part, with what was left out.
func (r *Result) AddSkipped(notes ...string) {
	if len(notes) == 0 {
		return
	}
	r.Summary.Incomplete++
	for _, n := range notes {
		if len(r.Skipped) < 200 {
			r.Skipped = append(r.Skipped, n)
		}
	}
}

// Gaps says in words why the evidence is incomplete ("" when it is not).
func (r *Result) Gaps() string {
	s := r.Summary
	var parts []string
	if s.Errors > 0 {
		parts = append(parts, fmt.Sprintf("%d of %d objects could not be read", s.Errors, s.Objects))
	}
	if s.Incomplete > 0 {
		parts = append(parts, fmt.Sprintf("%d read only in part (size or depth limits; see skipped)", s.Incomplete))
	}
	if r.Truncated {
		parts = append(parts, "the scan stopped at its object limit")
	}
	return strings.Join(parts, ", ")
}

// NonNil makes the lists JSON writes as arrays empty rather than nil, so
// a result with no findings says [] (not null), and so does a finding with
// no algorithm.
func (r *Result) NonNil() {
	if r.Findings == nil {
		r.Findings = []Finding{}
	}
	for i := range r.Findings {
		if r.Findings[i].Algorithms == nil {
			r.Findings[i].Algorithms = []algo.Info{}
		}
	}
	for _, m := range []*map[string]int{&r.Summary.ByRisk, &r.Summary.ByFormat, &r.Summary.ByMigrate} {
		if *m == nil {
			*m = map[string]int{}
		}
	}
}

// Finish sorts findings and computes the score.
func (r *Result) Finish() {
	sort.SliceStable(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		if a.Risk != b.Risk {
			return a.Risk > b.Risk
		}
		return a.Location < b.Location
	})
	if len(r.Summary.ByStorageSSE) == 0 {
		r.Summary.ByStorageSSE = nil
	}
	r.NonNil()
	r.Assessment = Assess(r.Summary, r.Truncated)
	r.Score = Score(r.Summary)
	if r.Assessment == AssessmentNone {
		r.Score = 0 // missing evidence is not a clean bill of health
	}
	r.Finished = time.Now().UTC()
}

// Run scans every object in st.
func Run(ctx context.Context, st store.Store, o RunOptions) (*Result, error) {
	if o.Workers <= 0 {
		o.Workers = 8
	}
	res := NewResult(st.URL(""), o.Options)
	jobs := make(chan store.Object)
	var mu sync.Mutex
	var wg sync.WaitGroup
	scanned := 0

	for i := 0; i < o.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for obj := range jobs {
				head, labels, err := st.ReadHead(ctx, obj.Key, HeadSize)
				mu.Lock()
				scanned++
				if o.Progress != nil {
					o.Progress(scanned)
				}
				if err != nil {
					res.AddError(fmt.Sprintf("%s: %v", st.URL(obj.Key), err))
					mu.Unlock()
					continue
				}
				if sse := labels["s3_sse"]; sse != "" {
					res.Summary.ByStorageSSE[sse]++
				}
				mu.Unlock()

				f := Detect(obj.Key, head, o.Options)
				var extra []Finding
				var skipped []string
				if f2, note := whole(ctx, st, obj, head, f, o.Options); note != "" {
					skipped = append(skipped, note)
				} else if f2 != nil {
					f = f2
				}
				if !o.Shallow && wantDeep(obj, head) {
					var opened bool
					var more []string
					extra, more, opened = deep(ctx, st, obj, head, f, o.Options)
					skipped = append(skipped, more...)
					if opened && f != nil && sameAsMember(*f, extra) {
						// The head of a ZIP or tar shows a stored member's
						// content: the member's own finding reports it.
						f = nil
					}
				}
				mu.Lock()
				if len(skipped) > 0 {
					for i := range skipped {
						skipped[i] = st.URL(obj.Key) + skipped[i]
					}
					res.AddSkipped(skipped...)
				}
				if f != nil {
					f.Location, f.Size = st.URL(obj.Key), obj.Size
					for k, v := range labels {
						f.label(k, v)
					}
					res.Add(*f, o.MinRisk)
				}
				for _, x := range extra {
					if x.Location == "" {
						x.Location = st.URL(obj.Key)
					} else {
						x.Location = st.URL(obj.Key) + "!" + x.Location[strings.Index(x.Location, "!")+1:]
					}
					res.Add(x, o.MinRisk)
				}
				mu.Unlock()
			}
		}()
	}

	walkErr := st.Walk(ctx, func(obj store.Object) error {
		if obj.Skip != "" {
			return nil // links and special files are not read
		}
		if o.MaxObjects > 0 && res.Summary.Objects >= o.MaxObjects {
			res.Truncated = true
			return errStop{}
		}
		res.Summary.Objects++
		res.Summary.Bytes += obj.Size
		if obj.Err != nil {
			mu.Lock()
			res.AddError(fmt.Sprintf("%s: %v", st.URL(obj.Key), obj.Err))
			mu.Unlock()
			return nil
		}
		select {
		case jobs <- obj:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	close(jobs)
	wg.Wait()
	if x, ok := st.(interface{ Excluded() []string }); ok {
		for _, k := range x.Excluded() {
			res.ExcludedDirs = append(res.ExcludedDirs, st.URL(k))
		}
	}
	if walkErr != nil {
		if _, stop := walkErr.(errStop); !stop {
			return res, walkErr
		}
	}
	if err := ctx.Err(); err != nil {
		return res, err
	}

	res.Finish()
	return res, nil
}

// needsDeep reports whether a complete text head may hide embedded keys
// the head detector does not report (escaped or base64 PEM, or a key after
// other content).
func needsDeep(head []byte) bool {
	return bytes.Contains(head, []byte("LS0tLS1CRUdJTi")) || bytes.Contains(head, []byte(`-----BEGIN`)) && !bytes.HasPrefix(bytes.TrimSpace(head), []byte("-----BEGIN"))
}

// whole analyses a text file larger than its head as source code, server
// configuration or a dependency manifest, in full: a call or a setting
// past the first 256 KiB counts. It returns the finding, or a note when the
// file is too large to analyse in full.
func whole(ctx context.Context, st store.Store, obj store.Object, head []byte, primary *Finding, o Options) (*Finding, string) {
	if int64(len(head)) >= obj.Size || !isText(head) || !wholeFormat(primary) {
		return nil, ""
	}
	if obj.Size > MaxSourceSize {
		if primary != nil || isCodeName(obj.Key) || configName(obj.Key) {
			return nil, fmt.Sprintf(": analysed as source or configuration in its first 256 KiB only (larger than %s)", humanSize(MaxSourceSize))
		}
		return nil, ""
	}
	rc, err := st.Open(ctx, obj.Key)
	if err != nil {
		return nil, ""
	}
	defer rc.Close()
	data, _ := readCapped(rc, MaxSourceSize, obj.Size)
	if f := DetectWhole(obj.Key, data, o); f != nil {
		return f, ""
	}
	return primary, ""
}

// wantDeep reports whether an object needs more than its head: archives,
// text past the head or with embedded keys, and binary files that may hold
// a PEM key (a database row, a key compiled into a program).
func wantDeep(obj store.Object, head []byte) bool {
	more := int64(len(head)) < obj.Size
	switch {
	case isArchive(obj.Key, head) != "":
		return true
	case isText(head):
		return more || needsDeep(head)
	}
	return bytes.Contains(head, []byte("-----BEGIN ")) || bytes.Contains(head, []byte("LS0tLS1CRUdJTi")) || more && obj.Size <= MaxBinarySearch
}

// sameAsMember reports whether an archive's head finding repeats one of
// its members' findings.
func sameAsMember(f Finding, members []Finding) bool {
	if f.Format == FormatZip || f.Format == Format7z {
		return false // about the archive itself
	}
	names := func(f Finding) string {
		var n []string
		for _, a := range f.Algorithms {
			n = append(n, a.Name)
		}
		return strings.Join(n, ",")
	}
	for _, m := range members {
		if m.Format == f.Format && names(m) == names(f) {
			return true
		}
	}
	return false
}

// deep reads the whole object for deep findings. It returns them, what it
// left unread (each note starts with "!member: " or ": ", to follow the
// object's location), and whether the object is an archive whose members
// were read.
func deep(ctx context.Context, st store.Store, obj store.Object, head []byte, primary *Finding, o Options) ([]Finding, []string, bool) {
	d := &deepScan{o: o}
	kind := isArchive(obj.Key, head)
	if kind != "" {
		deepMemory.acquire(archiveReserve)
		defer deepMemory.release(archiveReserve)
	}
	var out []Finding
	switch {
	case int64(len(head)) >= obj.Size:
		out = d.findings("", obj.Key, head, primary, 0) // all of it
	case kind == "" && !isText(head) && obj.Size > MaxBinarySearch:
		// A large binary file: its head is searched, not the rest.
		out = d.findings("", obj.Key, head, primary, 0)
	case kind == "zip":
		// A ZIP is read from its end (the central directory): it is held
		// in memory, up to MaxDeepSize.
		size := min(obj.Size, MaxDeepSize)
		deepMemory.acquire(size)
		defer deepMemory.release(size)
		rc, err := st.Open(ctx, obj.Key)
		if err != nil {
			return nil, []string{": not read past its first 256 KiB: " + err.Error()}, false
		}
		defer rc.Close()
		data, _ := readCapped(rc, MaxDeepSize, size)
		out = d.findings("", obj.Key, data, primary, 0)
	default:
		// Everything else is streamed: tar and gzip members one by one,
		// text and binary files window by window.
		rc, err := st.Open(ctx, obj.Key)
		if err != nil {
			return nil, []string{": not read past its first 256 KiB: " + err.Error()}, false
		}
		defer rc.Close()
		br := bufio.NewReaderSize(rc, 64<<10)
		switch kind {
		case "tgz":
			out = d.gunzip("", obj.Key, br, 0)
		case "tar":
			d.opened = true
			out = d.tarMembers("", obj.Key, br, 0)
		default:
			first, _ := readCapped(br, searchWindow, min(obj.Size, searchWindow))
			out = d.stream("", obj.Key, first, br, primary, MaxDeepSize, false)
		}
	}
	var skipped []string
	for _, s := range d.skipped {
		if strings.HasPrefix(s, "!") {
			skipped = append(skipped, s)
		} else {
			skipped = append(skipped, ": "+s)
		}
	}
	return out, skipped, d.opened
}

// archiveReserve is the memory an archive's content may take while it is
// unpacked: up to maxArchiveDepth nested members of up to maxArchiveMember
// each, with room for buffers to grow.
var archiveReserve = int64(maxArchiveDepth) * maxArchiveMember * 3 / 2

// deepMemory bounds the memory every worker's deep reads take together,
// so many large files or compression bombs at once cannot exhaust it.
var deepMemory = newMemGate(1 << 30)

type memGate struct {
	mu   sync.Mutex
	cond *sync.Cond
	cap  int64
	used int64
}

func newMemGate(n int64) *memGate {
	g := &memGate{cap: n}
	g.cond = sync.NewCond(&g.mu)
	return g
}

func (g *memGate) acquire(n int64) {
	n = min(n, g.cap) // one read larger than the gate waits until it is alone
	g.mu.Lock()
	for g.used+n > g.cap {
		g.cond.Wait()
	}
	g.used += n
	g.mu.Unlock()
}

func (g *memGate) release(n int64) {
	n = min(n, g.cap)
	g.mu.Lock()
	g.used -= n
	g.mu.Unlock()
	g.cond.Broadcast()
}

// Assessment values.
const (
	AssessmentComplete = "complete"
	AssessmentPartial  = "partial"
	AssessmentNone     = "none"
)

// Assess says how complete a scan's evidence is.
func Assess(s Summary, truncated bool) string {
	switch {
	case s.Objects == 0 || s.Errors >= s.Objects:
		return AssessmentNone
	case s.Errors > 0 || s.Incomplete > 0 || truncated:
		return AssessmentPartial
	}
	return AssessmentComplete
}

// Score rates exposure from 100 (nothing at risk) down to 0. It depends
// only on how many findings are at risk, never on how many are safe, so
// harmless files cannot dilute real problems, and the worst finding caps it:
// any critical finding keeps it below 40, any high below 70, any medium
// below 90. ScoreReason says which.
func Score(s Summary) int {
	// Findings in test code are listed but never scored (review SCF-16).
	c, h, m, l := s.scored("critical"), s.scored("high"), s.scored("medium"), s.scored("low")
	// The worst finding sets a ceiling, so no number of harmless files can
	// make a critical key look fine; below it, the score decays smoothly
	// with the weighted count of findings, so it keeps separating estates
	// (4 critical findings from 40) and rises with every one fixed.
	// Findings without risk never enter it: volume cannot dilute risk.
	ceiling := 100.0
	switch {
	case c > 0:
		ceiling = 39
	case h > 0:
		ceiling = 69
	case m > 0:
		ceiling = 89
	case l > 0:
		ceiling = 99
	}
	points := float64(25*c + 10*h + 3*m + l)
	return int(math.Floor(ceiling * math.Exp(-points/scoreScale)))
}

// scoreScale sets how fast the score falls: 4 critical findings keep about
// 78% of the ceiling, 10 about 53%, 40 about 8%, 100 none.
const scoreScale = 400

// ScoreReason explains the score in one line: what holds it down, or that
// nothing does. It is empty when nothing was found at all.
func ScoreReason(s Summary) string {
	plural := func(n int, what string) string {
		if n == 1 {
			return fmt.Sprintf("1 %s finding", what)
		}
		return fmt.Sprintf("%d %s findings", n, what)
	}
	switch {
	case s.scored("critical") > 0:
		return "Held below 40 by " + plural(s.scored("critical"), "critical") + "; it rises as they are fixed."
	case s.scored("high") > 0:
		return "Held below 70 by " + plural(s.scored("high"), "high") + "; it rises as they are fixed."
	case s.scored("medium") > 0:
		return "Held below 90 by " + plural(s.scored("medium"), "medium") + "; it rises as they are fixed."
	case s.scored("low") > 0:
		return "Only low-risk findings remain (" + plural(s.scored("low"), "low") + ")."
	case s.Findings > 0 && len(s.TestCode) > 0:
		return "Only findings in test code remain: they are listed, not scored."
	case s.Findings > 0:
		return "No quantum-vulnerable or weak cryptography found."
	}
	return ""
}
