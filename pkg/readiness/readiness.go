// Package readiness builds the Quantum Readiness Index: which well-known
// sites can negotiate post-quantum key exchange for TLS today.
//
// Each site gets a small number of ordinary TLS handshakes (the same as a
// browser's), nothing more. Sites can opt out.
package readiness

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miteshpant/rewrap/pkg/netscan"
	"github.com/miteshpant/rewrap/pkg/scan"
)

// Target is one site to probe.
type Target struct {
	Domain   string `json:"domain"`
	Category string `json:"category"`
	Rank     int    `json:"rank,omitempty"`
}

// Result is the outcome for one site.
type Result struct {
	Domain      string `json:"domain"`
	Category    string `json:"category"`
	Rank        int    `json:"rank,omitempty"`
	Host        string `json:"host,omitempty"` // host actually probed (www. fallback)
	Reachable   bool   `json:"reachable"`
	PostQuantum bool   `json:"post_quantum"`
	Group       string `json:"group,omitempty"` // negotiated key exchange
	Version     string `json:"version,omitempty"`
	LegacyTLS   bool   `json:"legacy_tls"`
	CertKey     string `json:"cert_key,omitempty"`
	Error       string `json:"error,omitempty"`
}

// CategorySummary aggregates one category.
type CategorySummary struct {
	Reachable   int     `json:"reachable"`
	PostQuantum int     `json:"post_quantum"`
	PercentPQ   float64 `json:"percent_pq"`
}

// Summary aggregates a snapshot.
type Summary struct {
	Scanned     int                        `json:"scanned"`
	Reachable   int                        `json:"reachable"`
	Unreachable int                        `json:"unreachable"`
	PostQuantum int                        `json:"post_quantum"`
	LegacyTLS   int                        `json:"legacy_tls"`
	PercentPQ   float64                    `json:"percent_pq"`
	Categories  map[string]CategorySummary `json:"categories"`
	Groups      map[string]int             `json:"groups"`
}

// Snapshot is one run of the index.
type Snapshot struct {
	Date    time.Time `json:"date"`
	Tool    string    `json:"tool"`
	Summary Summary   `json:"summary"`
	Results []Result  `json:"results"`
}

// Delta compares two snapshots.
type Delta struct {
	Previous      string   `json:"previous,omitempty"`
	PercentChange float64  `json:"percent_change"`
	Adopted       []string `json:"adopted"` // gained post-quantum key exchange
	Dropped       []string `json:"dropped"` // lost it
}

// HistoryPoint is one dated percentage, for the trend chart.
type HistoryPoint struct {
	Date      string  `json:"date"`
	PercentPQ float64 `json:"percent_pq"`
	Reachable int     `json:"reachable"`
	// Categories holds each category's percentage, so a trend can follow
	// the same kind of site even when sites are added to the index.
	Categories map[string]float64 `json:"categories,omitempty"`
}

// Options tune a run.
type Options struct {
	Workers int
	Timeout time.Duration
}

func normalize(d string) string {
	d = strings.ToLower(strings.TrimSpace(d))
	for _, p := range []string{"https://", "http://"} {
		d = strings.TrimPrefix(d, p)
	}
	d, _, _ = strings.Cut(d, "/")
	return strings.TrimSuffix(d, ".")
}

// ParseTargets reads lines of "domain", "rank,domain" or "domain,category".
// Blank lines, comments (#) and duplicates are skipped.
func ParseTargets(r io.Reader, defaultCategory string) ([]Target, error) {
	var out []Target
	seen := map[string]bool{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ",")
		t := Target{Category: defaultCategory}
		switch {
		case len(parts) == 1:
			t.Domain = parts[0]
		case len(parts) >= 2:
			if n, err := strconv.Atoi(strings.TrimSpace(parts[0])); err == nil {
				t.Rank, t.Domain = n, parts[1]
			} else {
				t.Domain, t.Category = parts[0], strings.TrimSpace(parts[1])
			}
		}
		t.Domain = normalize(t.Domain)
		if t.Domain == "" || seen[t.Domain] {
			continue
		}
		seen[t.Domain] = true
		out = append(out, t)
	}
	return out, sc.Err()
}

// LoadTargets reads a target file.
func LoadTargets(path, defaultCategory string) ([]Target, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseTargets(f, defaultCategory)
}

// ApplyOptOut drops targets whose domain is, or is under, an opted-out domain.
func ApplyOptOut(ts []Target, optOut []string) []Target {
	var out []Target
	for _, t := range ts {
		skip := false
		for _, o := range optOut {
			o = normalize(o)
			if o != "" && (t.Domain == o || strings.HasSuffix(t.Domain, "."+o)) {
				skip = true
				break
			}
		}
		if !skip {
			out = append(out, t)
		}
	}
	return out
}

func probe(ctx context.Context, host string) (*scan.Finding, error) {
	h, port := host, "443"
	if hh, pp, err := net.SplitHostPort(host); err == nil {
		h, port = hh, pp
	}
	return netscan.Probe(ctx, netscan.Target{Scheme: "tls", Host: h, Port: port}, scan.Options{SecrecyYears: 10})
}

func resultFrom(t Target, host string, f *scan.Finding) Result {
	r := Result{Domain: t.Domain, Category: t.Category, Rank: t.Rank, Host: host, Reachable: true,
		PostQuantum: f.Labels["pq_key_exchange"] == "yes", Group: f.Labels["key_exchange"],
		Version: f.Labels["version"], LegacyTLS: f.Labels["legacy_versions"] == "yes"}
	for _, a := range f.Algorithms {
		n := a.Name
		if strings.Contains(n, "signature") || strings.HasPrefix(n, "ECDSA") || n == "Ed25519" {
			r.CertKey = strings.TrimSuffix(n, " signature")
			break
		}
	}
	if r.Host == t.Domain {
		r.Host = ""
	}
	return r
}

// Run probes every target. Sites that do not answer on the bare domain are
// retried as www.<domain>.
func Run(ctx context.Context, targets []Target, o Options) *Snapshot {
	if o.Workers <= 0 {
		o.Workers = 16
	}
	if o.Timeout > 0 {
		netscan.Timeout = o.Timeout
	}
	results := make([]Result, len(targets))
	var wg sync.WaitGroup
	sem := make(chan struct{}, o.Workers)
	for i, t := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, t Target) {
			defer wg.Done()
			defer func() { <-sem }()
			f, err := probe(ctx, t.Domain)
			host := t.Domain
			if err != nil && !strings.HasPrefix(t.Domain, "www.") && !strings.Contains(t.Domain, ":") {
				if f2, err2 := probe(ctx, "www."+t.Domain); err2 == nil {
					f, err, host = f2, nil, "www."+t.Domain
				}
			}
			if err != nil {
				results[i] = Result{Domain: t.Domain, Category: t.Category, Rank: t.Rank, Error: shortError(err)}
				return
			}
			results[i] = resultFrom(t, host, f)
		}(i, t)
	}
	wg.Wait()
	return &Snapshot{Date: time.Now().UTC(), Tool: "rewrap", Results: results, Summary: summarize(results)}
}

func shortError(err error) string {
	s := err.Error()
	switch {
	case strings.Contains(s, "no such host"):
		return "DNS lookup failed"
	case strings.Contains(s, "timeout"), strings.Contains(s, "deadline exceeded"):
		return "timed out"
	case strings.Contains(s, "connection refused"):
		return "connection refused"
	}
	if len(s) > 100 {
		s = s[:100] + "…"
	}
	return s
}

func pct(n, d int) float64 {
	if d == 0 {
		return 0
	}
	return math.Round(1000*float64(n)/float64(d)) / 10
}

// Summarize aggregates results.
func Summarize(rs []Result) Summary { return summarize(rs) }

func summarize(rs []Result) Summary {
	s := Summary{Scanned: len(rs), Categories: map[string]CategorySummary{}, Groups: map[string]int{}}
	for _, r := range rs {
		if !r.Reachable {
			s.Unreachable++
			continue
		}
		s.Reachable++
		c := s.Categories[r.Category]
		c.Reachable++
		if r.PostQuantum {
			s.PostQuantum++
			c.PostQuantum++
		}
		if r.LegacyTLS {
			s.LegacyTLS++
		}
		if r.Group != "" {
			s.Groups[r.Group]++
		}
		s.Categories[r.Category] = c
	}
	s.PercentPQ = pct(s.PostQuantum, s.Reachable)
	for k, c := range s.Categories {
		c.PercentPQ = pct(c.PostQuantum, c.Reachable)
		s.Categories[k] = c
	}
	return s
}

// Compare lists sites that adopted or dropped post-quantum key exchange.
func Compare(prev, cur *Snapshot) *Delta {
	d := &Delta{Adopted: []string{}, Dropped: []string{}}
	if prev == nil {
		return d
	}
	d.Previous = prev.Date.Format("2006-01-02")
	before := map[string]Result{}
	for _, r := range prev.Results {
		before[r.Domain] = r
	}
	for _, r := range cur.Results {
		p, ok := before[r.Domain]
		if !ok || !p.Reachable || !r.Reachable {
			continue
		}
		switch {
		case r.PostQuantum && !p.PostQuantum:
			d.Adopted = append(d.Adopted, r.Domain)
		case !r.PostQuantum && p.PostQuantum:
			d.Dropped = append(d.Dropped, r.Domain)
		}
	}
	sort.Strings(d.Adopted)
	sort.Strings(d.Dropped)
	d.PercentChange = math.Round(10*(cur.Summary.PercentPQ-prev.Summary.PercentPQ)) / 10
	return d
}

// Load reads a snapshot JSON file.
func Load(path string) (*Snapshot, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s Snapshot
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("readiness: %s: %w", path, err)
	}
	return &s, nil
}

// LoadHistory reads history.json (missing file = empty history).
func LoadHistory(path string) ([]HistoryPoint, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var h []HistoryPoint
	return h, json.Unmarshal(b, &h)
}

// AppendHistory adds (or replaces) the point for the snapshot's date.
func AppendHistory(h []HistoryPoint, s *Snapshot) []HistoryPoint {
	day := s.Date.Format("2006-01-02")
	out := []HistoryPoint{}
	for _, p := range h {
		if p.Date != day {
			out = append(out, p)
		}
	}
	cats := map[string]float64{}
	for k, c := range s.Summary.Categories {
		cats[k] = c.PercentPQ
	}
	out = append(out, HistoryPoint{Date: day, PercentPQ: s.Summary.PercentPQ, Reachable: s.Summary.Reachable, Categories: cats})
	sort.Slice(out, func(i, j int) bool { return out[i].Date < out[j].Date })
	return out
}
