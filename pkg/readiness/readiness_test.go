package readiness

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func server(t *testing.T, mutate func(*tls.Config)) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = &tls.Config{}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	if mutate != nil {
		mutate(srv.TLS)
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "https://")
}

func TestParseTargets(t *testing.T) {
	in := `# comment
1,google.com
2,https://Example.ORG/
chase.com,bank
www.gov.uk,government

1,google.com
`
	got, err := ParseTargets(strings.NewReader(in), "top")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 {
		t.Fatalf("targets %+v", got)
	}
	want := []Target{{"google.com", "top", 1}, {"example.org", "top", 2}, {"chase.com", "bank", 0}, {"www.gov.uk", "government", 0}}
	for i, w := range want {
		if got[i] != w {
			t.Errorf("target %d = %+v, want %+v", i, got[i], w)
		}
	}
}

func TestOptOut(t *testing.T) {
	ts := []Target{{Domain: "a.com"}, {Domain: "b.com"}, {Domain: "shop.c.com"}}
	got := ApplyOptOut(ts, []string{"b.com", "c.com"})
	if len(got) != 1 || got[0].Domain != "a.com" {
		t.Fatalf("opt-out %+v", got)
	}
}

func TestRunAndSummary(t *testing.T) {
	pq := server(t, nil)
	classical := server(t, func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} })
	legacy := server(t, func(c *tls.Config) {
		c.MinVersion = tls.VersionTLS10
		c.CurvePreferences = []tls.CurveID{tls.CurveP256}
	})
	targets := []Target{
		{Domain: pq, Category: "bank", Rank: 1},
		{Domain: classical, Category: "bank", Rank: 2},
		{Domain: legacy, Category: "government", Rank: 3},
		{Domain: "127.0.0.1:1", Category: "government", Rank: 4}, // unreachable
	}
	snap := Run(context.Background(), targets, Options{Workers: 4, Timeout: 3 * time.Second})
	if len(snap.Results) != 4 {
		t.Fatalf("results %d", len(snap.Results))
	}
	by := map[string]Result{}
	for _, r := range snap.Results {
		by[r.Domain] = r
	}
	if r := by[pq]; !r.Reachable || !r.PostQuantum || r.Group != "X25519MLKEM768" || r.Version != "TLS 1.3" {
		t.Fatalf("pq result %+v", r)
	}
	if r := by[classical]; !r.Reachable || r.PostQuantum || r.Group != "X25519" {
		t.Fatalf("classical result %+v", r)
	}
	if r := by[legacy]; !r.LegacyTLS || r.PostQuantum {
		t.Fatalf("legacy result %+v", r)
	}
	if r := by["127.0.0.1:1"]; r.Reachable || r.Error == "" {
		t.Fatalf("unreachable result %+v", r)
	}
	s := snap.Summary
	if s.Scanned != 4 || s.Reachable != 3 || s.PostQuantum != 1 || s.LegacyTLS != 1 {
		t.Fatalf("summary %+v", s)
	}
	if s.PercentPQ != 33.3 {
		t.Fatalf("percent %v", s.PercentPQ)
	}
	if c := s.Categories["bank"]; c.Reachable != 2 || c.PostQuantum != 1 || c.PercentPQ != 50 {
		t.Fatalf("bank category %+v", c)
	}
}

func TestCompare(t *testing.T) {
	prev := &Snapshot{Results: []Result{
		{Domain: "a.com", Reachable: true, PostQuantum: false},
		{Domain: "b.com", Reachable: true, PostQuantum: true},
	}}
	cur := &Snapshot{Results: []Result{
		{Domain: "a.com", Reachable: true, PostQuantum: true},
		{Domain: "b.com", Reachable: true, PostQuantum: false},
		{Domain: "c.com", Reachable: true, PostQuantum: true},
	}}
	cur.Summary = summarize(cur.Results)
	prev.Summary = summarize(prev.Results)
	d := Compare(prev, cur)
	if strings.Join(d.Adopted, ",") != "a.com" || strings.Join(d.Dropped, ",") != "b.com" {
		t.Fatalf("delta %+v", d)
	}
	if d.PercentChange != 16.7 {
		t.Fatalf("percent change %v", d.PercentChange)
	}
}

func TestWriteSite(t *testing.T) {
	dir := t.TempDir()
	snap := &Snapshot{Date: time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC), Results: []Result{
		{Domain: "pq.example", Category: "top", Rank: 1, Reachable: true, PostQuantum: true, Group: "X25519MLKEM768", Version: "TLS 1.3"},
		{Domain: "<script>evil</script>.example", Category: "bank", Rank: 2, Reachable: true, Group: "X25519", Version: "TLS 1.2", LegacyTLS: true},
	}}
	snap.Summary = summarize(snap.Results)
	history := AppendHistory([]HistoryPoint{{Date: "2026-11-30", PercentPQ: 40, Categories: map[string]float64{"top": 80}}}, snap)
	if last := history[len(history)-1]; last.Categories["top"] != 100 || last.Categories["bank"] != 0 {
		t.Fatalf("history keeps each category: %+v", last)
	}
	if err := WriteSite(dir, snap, &Delta{Adopted: []string{"pq.example"}}, history); err != nil {
		t.Fatal(err)
	}
	html, err := os.ReadFile(filepath.Join(dir, "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Quantum Readiness Index", "50", "pq.example", "Methodology", "opt-out", "2026-12-07", "Top sites", "<polyline points=\"0.0,30.0 600.0,10.0\"",
		"joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities", "Executive Order 14412"} {
		if !bytes.Contains(html, []byte(want)) {
			t.Errorf("dashboard missing %q", want)
		}
	}
	if bytes.Contains(html, []byte("<script>evil")) {
		t.Fatal("domain not escaped")
	}
	if bytes.Contains(html, []byte("https://cdn")) {
		t.Fatal("dashboard must be self-contained")
	}
	for _, f := range []string{"latest.json", "badge.json"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("%s not written", f)
		}
	}
	snap2, err := Load(filepath.Join(dir, "latest.json"))
	if err != nil || snap2.Summary.PostQuantum != 1 {
		t.Fatalf("Load: %+v %v", snap2, err)
	}
}

func TestSectorNames(t *testing.T) {
	for k, want := range map[string]string{"telecom": "Communications", "energy": "Energy", "bank": "Banks", "": "Other"} {
		if got := categoryName(k); got != want {
			t.Errorf("categoryName(%q) = %q, want %q", k, got, want)
		}
	}
}

func TestSectorListCoversNamedSectors(t *testing.T) {
	// The December 2026 joint statement names technology, communications,
	// financial services, energy and healthcare.
	ts, err := LoadTargets("../../index/sectors.csv", "")
	if err != nil {
		t.Fatal(err)
	}
	count := map[string]int{}
	for _, x := range ts {
		count[x.Category]++
	}
	for _, c := range []string{"cloud", "telecom", "bank", "energy", "health"} {
		if count[c] < 10 {
			t.Errorf("sector %s has %d sites, want at least 10", c, count[c])
		}
	}
}

// The percentage is of reachable sites; the page must say so and show how
// many sites could not be reached, so a probe outage cannot quietly move
// the headline.
func TestUnreachableSitesAreShown(t *testing.T) {
	dir := t.TempDir()
	snap := &Snapshot{Date: time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC), Results: []Result{
		{Domain: "pq.example", Category: "top", Rank: 1, Reachable: true, PostQuantum: true},
		{Domain: "old.example", Category: "top", Rank: 2, Reachable: true},
		{Domain: "down1.example", Category: "top", Rank: 3, Error: "timeout"},
		{Domain: "down2.example", Category: "top", Rank: 4, Error: "refused"},
	}}
	snap.Summary = summarize(snap.Results)
	if snap.Summary.Unreachable != 2 {
		t.Fatalf("unreachable = %d", snap.Summary.Unreachable)
	}
	if err := WriteSite(dir, snap, &Delta{}, nil); err != nil {
		t.Fatal(err)
	}
	html, _ := os.ReadFile(filepath.Join(dir, "index.html"))
	for _, want := range []string{"of reachable sites support post-quantum TLS", "2 could not be reached"} {
		if !bytes.Contains(html, []byte(want)) {
			t.Errorf("dashboard missing %q", want)
		}
	}
}

func TestTrendsFallBackToOverall(t *testing.T) {
	snap := &Snapshot{Results: []Result{{Domain: "a.example", Category: "top", Reachable: true}}}
	snap.Summary = summarize(snap.Results)
	// Older history without categories: one overall line.
	got := trends([]HistoryPoint{{Date: "2026-12-05", PercentPQ: 60}, {Date: "2026-12-12", PercentPQ: 62}}, snap)
	if len(got) != 1 || got[0].Name != "All sites" {
		t.Fatalf("fallback trend: %+v", got)
	}
	// A category needs two points before it gets a line.
	got = trends([]HistoryPoint{{Date: "2026-12-05", PercentPQ: 60}, {Date: "2026-12-12", PercentPQ: 62, Categories: map[string]float64{"top": 70}}}, snap)
	if len(got) != 1 || got[0].Name != "All sites" {
		t.Fatalf("one category point: %+v", got)
	}
}
