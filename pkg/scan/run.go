package scan

import (
	"bytes"
	"context"
	"fmt"
	"io"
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
}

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
				if !o.Shallow && (isArchive(obj.Key, head) != "" || (isText(head) && int64(len(head)) < obj.Size) || (isText(head) && needsDeep(head))) {
					extra = deep(ctx, st, obj, head, f, o.Options)
				}
				mu.Lock()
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

// deep reads the whole object (up to MaxDeepSize) for deep findings.
func deep(ctx context.Context, st store.Store, obj store.Object, head []byte, primary *Finding, o Options) []Finding {
	data := head
	if int64(len(head)) < obj.Size {
		rc, err := st.Open(ctx, obj.Key)
		if err != nil {
			return nil
		}
		defer rc.Close()
		b, err := io.ReadAll(io.LimitReader(rc, MaxDeepSize))
		if err != nil {
			return nil
		}
		data = b
	}
	return deepFindings(obj.Key, data, primary, o, 0)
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
	case s.Errors > 0 || truncated:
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
	c, h, m, l := s.ByRisk["critical"], s.ByRisk["high"], s.ByRisk["medium"], s.ByRisk["low"]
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
	case s.ByRisk["critical"] > 0:
		return "Held below 40 by " + plural(s.ByRisk["critical"], "critical") + "; it rises as they are fixed."
	case s.ByRisk["high"] > 0:
		return "Held below 70 by " + plural(s.ByRisk["high"], "high") + "; it rises as they are fixed."
	case s.ByRisk["medium"] > 0:
		return "Held below 90 by " + plural(s.ByRisk["medium"], "medium") + "; it rises as they are fixed."
	case s.ByRisk["low"] > 0:
		return "Only low-risk findings remain (" + plural(s.ByRisk["low"], "low") + ")."
	case s.Findings > 0:
		return "No quantum-vulnerable or weak cryptography found."
	}
	return ""
}
