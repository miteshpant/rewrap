package scanbench

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/pkg/k8sscan"
	"github.com/miteshpant/rewrap/pkg/netscan"
	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/pkg/store"
	"github.com/miteshpant/rewrap/pkg/winstore"
)

var (
	update    = flag.Bool("update", false, "rewrite the results table in docs/benchmark.md")
	corpusOut = flag.String("corpus", "", "also write the corpus and labels.json to this directory (for running other scanners)")
)

// Minimum precision and recall for every category. A drop below these fails
// the build; any other change fails until docs/benchmark.md is updated with
// -update, so every change in the numbers shows up in review.
const floor = 0.9

type row struct {
	category        string
	samples         int // files or endpoint questions
	expected, found int // positives, and positives detected with the right format
	fp              int // negatives reported, or properties claimed that are false
	verdictOK       int // detected positives with the right quantum-vulnerable verdict
	verdicts        int // detected positives that have a verdict to check
}

func (r row) precision() float64 {
	if r.found+r.fp == 0 {
		return 1
	}
	return float64(r.found) / float64(r.found+r.fp)
}

func (r row) recall() float64 {
	if r.expected == 0 {
		return 1
	}
	return float64(r.found) / float64(r.expected)
}

func TestDetectionBenchmark(t *testing.T) {
	if err := requireOpenSSL(); err != nil {
		t.Skip(err)
	}
	// Let the local servers offer TLS 1.0 and RSA key transport, as old
	// servers do; Go refuses both by default.
	t.Setenv("GODEBUG", "tlsrsakex=1,tls10server=1,tls3des=1")

	dir := t.TempDir()
	if *corpusOut != "" {
		dir = *corpusOut
	}
	samples, err := Generate(dir)
	if err != nil {
		t.Fatal(err)
	}
	if *corpusOut != "" {
		if err := WriteLabels(dir, samples); err != nil {
			t.Fatal(err)
		}
	}
	rows := map[string]*row{}
	get := func(c string) *row {
		if rows[c] == nil {
			rows[c] = &row{category: c}
		}
		return rows[c]
	}

	// Files.
	st, err := store.Open(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	res, err := scan.Run(context.Background(), st, scan.RunOptions{Options: scan.Options{SecrecyYears: 10}, Workers: 4})
	if err != nil {
		t.Fatal(err)
	}
	bySample := map[string][]scan.Finding{}
	for _, f := range res.Findings {
		rel := relative(dir, f.Location)
		owner := ""
		for _, s := range samples {
			if rel == s.Path || strings.HasPrefix(rel, s.Path+"!") || strings.HasPrefix(rel, s.Path+"/") || strings.HasPrefix(rel, s.Path+"#") {
				owner = s.Path
				break
			}
		}
		if owner == "" {
			if !strings.HasSuffix(rel, "labels.json") {
				t.Errorf("finding outside the corpus: %s", f.Location)
			}
			continue
		}
		bySample[owner] = append(bySample[owner], f)
	}
	for _, s := range samples {
		r := get(s.Category)
		r.samples++
		got := bySample[s.Path]
		if s.Negative {
			if len(got) > 0 {
				r.fp++
				t.Logf("false positive: %s (%s): reported as %s", s.Path, s.Note, describe(got))
			}
			continue
		}
		r.expected++
		var hit *scan.Finding
		for i := range got {
			if got[i].Format == s.Format {
				hit = &got[i]
				break
			}
		}
		if hit == nil {
			t.Logf("missed: %s (%s): want %s, got %s", s.Path, s.Note, s.Format, describe(got))
			continue
		}
		r.found++
		r.verdicts++
		missing := missingAlgorithms(hit, s.Algorithms)
		switch {
		case hit.QuantumVulnerable != s.QuantumVulnerable:
			t.Logf("wrong verdict: %s (%s): quantum-vulnerable %v, want %v", s.Path, s.Note, hit.QuantumVulnerable, s.QuantumVulnerable)
		case len(missing) > 0:
			t.Logf("wrong verdict: %s (%s): %v not named (got %v)", s.Path, s.Note, missing, hit.Algorithms)
		default:
			r.verdictOK++
		}
	}

	// Endpoints.
	eps, stop, err := StartEndpoints()
	defer stop()
	if err != nil {
		t.Fatal(err)
	}
	var targets []string
	for _, e := range eps {
		targets = append(targets, e.Target)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	nres := netscan.Scan(ctx, targets, scan.Options{SecrecyYears: 10}, 4)
	byTarget := map[string]*scan.Finding{}
	for i := range nres.Findings {
		byTarget[nres.Findings[i].Location] = &nres.Findings[i]
	}
	for _, e := range eps {
		r := get(e.Category)
		f := byTarget[e.Target]
		if f == nil {
			for p, want := range e.Props {
				r.samples++
				if want {
					r.expected++
				}
				t.Logf("endpoint not reported: %s (%s), question %q", e.Target, e.Note, p)
			}
			continue
		}
		got := Answers(e.Category, f)
		for p, want := range e.Props {
			r.samples++
			switch {
			case want && got[p]:
				r.expected++
				r.found++
			case want:
				r.expected++
				t.Logf("missed: %s (%s): %q", e.Target, e.Note, p)
			case got[p]:
				r.fp++
				t.Logf("false positive: %s (%s): %q", e.Target, e.Note, p)
			}
		}
	}

	// Kubernetes: objects in a cluster, through its API.
	kcfg, ksamples, kstop, err := K8sCluster()
	if err != nil {
		t.Fatal(err)
	}
	defer kstop()
	kres := k8sscan.Scan(context.Background(), kcfg, k8sscan.Options{Options: scan.Options{SecrecyYears: 10}})
	if len(kres.ErrorList) > 0 {
		t.Fatalf("kubernetes scan: %v", kres.ErrorList)
	}
	scoreLocated(t, get, "Kubernetes", kres.Findings, ksamples)

	// Windows: certificate store entries and AD CS templates.
	wentries, wtemplates, wsamples, err := WindowsSamples()
	if err != nil {
		t.Fatal(err)
	}
	ts, err := winstore.ParseLDIF(strings.NewReader(wtemplates))
	if err != nil {
		t.Fatal(err)
	}
	wres := winstore.Combined("BENCH01", "bench", wentries, ts, nil, scan.Options{SecrecyYears: 10})
	scoreLocated(t, get, "Windows", wres.Findings, wsamples)

	table := render(rows, len(samples), len(eps))
	t.Log("\n" + table)
	for _, r := range rows {
		if r.precision() < floor || r.recall() < floor {
			t.Errorf("%s: precision %.0f%%, recall %.0f%%, below the %.0f%% floor", r.category, 100*r.precision(), 100*r.recall(), 100*floor)
		}
	}
	doc := filepath.Join("..", "..", "docs", "benchmark.md")
	b, err := os.ReadFile(doc)
	if err != nil {
		t.Fatal(err)
	}
	const start, end = "<!-- benchmark:start -->\n", "<!-- benchmark:end -->"
	i, j := strings.Index(string(b), start), strings.Index(string(b), end)
	if i < 0 || j < i {
		t.Fatalf("%s has no benchmark markers", doc)
	}
	current := string(b[i+len(start) : j])
	if current == table {
		return
	}
	if *update {
		out := string(b[:i+len(start)]) + table + string(b[j:])
		if err := os.WriteFile(doc, []byte(out), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Errorf("docs/benchmark.md is out of date; run: go test ./internal/scanbench -run TestDetectionBenchmark -update")
}

func relative(dir, loc string) string {
	loc = strings.TrimPrefix(loc, "file://")
	if r, err := filepath.Rel(dir, loc); err == nil && !strings.HasPrefix(r, "..") {
		return filepath.ToSlash(r)
	}
	// Archive members: <archive path>!<member>.
	if k := strings.Index(loc, "!"); k > 0 {
		if r, err := filepath.Rel(dir, loc[:k]); err == nil {
			return filepath.ToSlash(r) + loc[k:]
		}
	}
	return loc
}

func describe(fs []scan.Finding) string {
	if len(fs) == 0 {
		return "nothing"
	}
	var out []string
	for _, f := range fs {
		out = append(out, fmt.Sprintf("%s (quantum-vulnerable %v)", f.Format, f.QuantumVulnerable))
	}
	return strings.Join(out, ", ")
}

func pct(v float64) string { return fmt.Sprintf("%.0f%%", 100*v) }

var order = []string{"keys", "certificates", "keystores", "encrypted files", "archives", "source code", "look-alikes", "TLS endpoints", "SSH endpoints", "Kubernetes", "Windows"}

func render(rows map[string]*row, files, endpoints int) string {
	var b strings.Builder
	b.WriteString("| Category | Cases | Expected | Found | False positives | Precision | Recall | Verdict correct |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- |\n")
	var all row
	cats := append([]string{}, order...)
	for c := range rows {
		if !contains(cats, c) {
			cats = append(cats, c)
		}
	}
	sort.SliceStable(cats, func(i, j int) bool { return index(order, cats[i]) < index(order, cats[j]) })
	for _, c := range cats {
		r := rows[c]
		if r == nil {
			continue
		}
		verdict := "n/a"
		if r.verdicts > 0 {
			verdict = fmt.Sprintf("%d of %d", r.verdictOK, r.verdicts)
		}
		fmt.Fprintf(&b, "| %s | %d | %d | %d | %d | %s | %s | %s |\n", r.category, r.samples, r.expected, r.found, r.fp, pct(r.precision()), pct(r.recall()), verdict)
		all.samples += r.samples
		all.expected += r.expected
		all.found += r.found
		all.fp += r.fp
		all.verdictOK += r.verdictOK
		all.verdicts += r.verdicts
	}
	fmt.Fprintf(&b, "| **All** | %d | %d | %d | %d | %s | %s | %d of %d |\n", all.samples, all.expected, all.found, all.fp, pct(all.precision()), pct(all.recall()), all.verdictOK, all.verdicts)
	fmt.Fprintf(&b, "\nCorpus: %d files and %d live endpoints (%d TLS questions, %d SSH questions per server).\n", files, endpoints, len(TLSProps), len(SSHProps))
	return b.String()
}

func contains(s []string, v string) bool { return index(s, v) < len(s) }

func index(s []string, v string) int {
	for i, x := range s {
		if x == v {
			return i
		}
	}
	return len(s)
}

// scoreLocated scores findings that name their own location (clusters,
// stores, directories) against labelled samples of one category.
func scoreLocated(t *testing.T, get func(string) *row, category string, findings []scan.Finding, samples []Sample) {
	t.Helper()
	byLoc := map[string]*scan.Finding{}
	for i := range findings {
		byLoc[findings[i].Location] = &findings[i]
	}
	for _, s := range samples {
		r := get(s.Category)
		r.samples++
		f := byLoc[s.Path]
		delete(byLoc, s.Path)
		if s.Negative {
			if f != nil {
				r.fp++
				t.Logf("false positive: %s (%s): reported as %s", s.Path, s.Note, f.Format)
			}
			continue
		}
		r.expected++
		if f == nil || f.Format != s.Format {
			t.Logf("missed: %s (%s): want %s", s.Path, s.Note, s.Format)
			continue
		}
		r.found++
		r.verdicts++
		if f.QuantumVulnerable == s.QuantumVulnerable {
			r.verdictOK++
		} else {
			t.Logf("wrong verdict: %s (%s): quantum-vulnerable %v, want %v", s.Path, s.Note, f.QuantumVulnerable, s.QuantumVulnerable)
		}
	}
	for loc, f := range byLoc {
		get(category).fp++
		t.Logf("false positive: %s: unlabelled finding %s", loc, f.Format)
	}
}

func missingAlgorithms(f *scan.Finding, want []string) []string {
	var out []string
	for _, w := range want {
		ok := false
		for _, a := range f.Algorithms {
			ok = ok || a.Name == w
		}
		if !ok {
			out = append(out, w)
		}
	}
	return out
}
