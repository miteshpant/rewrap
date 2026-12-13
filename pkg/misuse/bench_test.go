package misuse

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the benchmark table in docs/misuse.md")

var wantRe = regexp.MustCompile(`(?://|#) want "([a-z0-9-]+)"`)

type counts struct{ tp, fp, fn int }

func (c counts) precision() float64 {
	if c.tp+c.fp == 0 {
		return 1
	}
	return float64(c.tp) / float64(c.tp+c.fp)
}

func (c counts) recall() float64 {
	if c.tp+c.fn == 0 {
		return 1
	}
	return float64(c.tp) / float64(c.tp+c.fn)
}

// TestBenchmark measures every rule on the labeled corpus. Each expected
// finding is marked with a `// want "rule"` comment on its line; every other
// report is a false positive.
func TestBenchmark(t *testing.T) {
	var files []string
	for _, ext := range []string{"go", "py", "java"} {
		m, _ := filepath.Glob("testdata/corpus/*." + ext)
		files = append(files, m...)
	}
	if len(files) == 0 {
		t.Fatal("no corpus")
	}
	per := map[string]*counts{}
	for _, r := range Rules() {
		per[r.ID] = &counts{}
	}
	var lines, cases int
	for _, path := range files {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]bool{}
		for i, line := range strings.Split(string(src), "\n") {
			lines++
			for _, m := range wantRe.FindAllStringSubmatch(line, -1) {
				want[fmt.Sprintf("%s:%d", m[1], i+1)] = true
			}
			if tl := strings.TrimLeft(strings.TrimSpace(line), "/# "); strings.HasPrefix(tl, "Positive") || strings.HasPrefix(tl, "Negative") {
				cases++
			}
		}
		var got []Finding
		switch filepath.Ext(path) {
		case ".go":
			got, err = CheckFile(path, src)
			if err != nil {
				t.Fatal(err)
			}
		case ".py":
			got = CheckPython(path, src)
		case ".java":
			got = CheckJava(path, src)
		}
		for _, g := range got {
			k := fmt.Sprintf("%s:%d", g.Rule, g.Line)
			if want[k] {
				per[g.Rule].tp++
				delete(want, k)
			} else {
				per[g.Rule].fp++
				t.Logf("false positive: %s:%d %s", path, g.Line, g.Rule)
			}
		}
		for k := range want {
			rule := strings.SplitN(k, ":", 2)[0]
			if per[rule] == nil {
				t.Fatalf("unknown rule in corpus: %s", rule)
			}
			per[rule].fn++
			t.Logf("missed: %s %s", path, k)
		}
	}
	var ids []string
	for id := range per {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var b strings.Builder
	fmt.Fprintf(&b, "| Rule | Expected | Found | False positives | Precision | Recall |\n| --- | --- | --- | --- | --- | --- |\n")
	var all counts
	for _, id := range ids {
		c := per[id]
		all.tp, all.fp, all.fn = all.tp+c.tp, all.fp+c.fp, all.fn+c.fn
		fmt.Fprintf(&b, "| `%s` | %d | %d | %d | %.0f%% | %.0f%% |\n", id, c.tp+c.fn, c.tp, c.fp, 100*c.precision(), 100*c.recall())
		if c.tp+c.fn == 0 {
			t.Errorf("rule %s has no positive case in the corpus", id)
		}
		if c.precision() < 0.9 || c.recall() < 0.9 {
			t.Errorf("%s: precision %.2f recall %.2f (want ≥ 0.90 each)", id, c.precision(), c.recall())
		}
	}
	fmt.Fprintf(&b, "| **All** | %d | %d | %d | %.0f%% | %.0f%% |\n", all.tp+all.fn, all.tp, all.fp, 100*all.precision(), 100*all.recall())
	fmt.Fprintf(&b, "\nCorpus: %d files, %d labeled cases, %d lines.\n", len(files), cases, lines)
	t.Log("\n" + b.String())

	doc := "../../docs/misuse.md"
	cur, err := os.ReadFile(doc)
	if err != nil {
		t.Fatal(err)
	}
	const start, end = "<!-- benchmark:start -->\n", "<!-- benchmark:end -->"
	i, j := strings.Index(string(cur), start), strings.Index(string(cur), end)
	if i < 0 || j < i {
		t.Fatal("docs/misuse.md lacks benchmark markers")
	}
	next := string(cur[:i+len(start)]) + b.String() + string(cur[j:])
	if *update {
		os.WriteFile(doc, []byte(next), 0o644)
	} else if next != string(cur) {
		t.Error("docs/misuse.md benchmark table is out of date: go test ./pkg/misuse -run Benchmark -update")
	}
}
