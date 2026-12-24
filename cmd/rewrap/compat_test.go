//go:build !rewrap_scanner && !rewrap_remediator && !rewrap_finder && !rewrap_agentwatch

package main

import (
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
)

var updateSurface = flag.Bool("update-surface", false, "rewrite testdata/cli-surface.txt after an intended change")

// The CLI's commands and flags are part of the compatibility promise
// (docs/compatibility.md): scripts and CI pipelines call them. A command
// or flag that disappears or is renamed fails this test; a new one must be
// added to the recorded surface on purpose.
func TestCLISurface(t *testing.T) {
	flagSets = &sync.Map{}
	defer func() { flagSets = nil }()
	// Every flag set, by the name each command gives it.
	names := map[string]bool{}
	for c := range commands {
		names[c] = true
	}
	re := regexp.MustCompile(`newFlags\(e, "([a-z0-9 -]+)"\)`)
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		b, _ := os.ReadFile(f)
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			names[m[1]] = true
		}
	}
	for n := range names {
		cli(t, "", append(strings.Fields(n), "-h")...)
	}
	var lines []string
	for n := range commands {
		lines = append(lines, "rewrap "+n)
	}
	flagSets.Range(func(k, v any) bool {
		v.(*flag.FlagSet).VisitAll(func(f *flag.Flag) {
			lines = append(lines, "rewrap "+k.(string)+" -"+f.Name)
		})
		return true
	})
	sort.Strings(lines)
	lines = dedupe(lines)
	checkSurface(t, "testdata/cli-surface.txt", lines, *updateSurface)
}

func dedupe(in []string) []string {
	var out []string
	for i, l := range in {
		if i == 0 || l != in[i-1] {
			out = append(out, l)
		}
	}
	return out
}

// checkSurface compares a surface with its recorded copy: anything removed
// is a breaking change; anything new must be recorded.
func checkSurface(t *testing.T, path string, now []string, update bool) {
	t.Helper()
	if update {
		os.MkdirAll(filepath.Dir(path), 0o755)
		if err := os.WriteFile(path, []byte(strings.Join(now, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%s missing: run go test -run Surface -update-surface", path)
	}
	was := strings.Split(strings.TrimSpace(string(b)), "\n")
	have := map[string]bool{}
	for _, l := range now {
		have[l] = true
	}
	had := map[string]bool{}
	for _, l := range was {
		had[l] = true
		if !have[l] {
			t.Errorf("breaking change: %q was removed or renamed (docs/compatibility.md says how to deprecate instead)", l)
		}
	}
	for _, l := range now {
		if !had[l] {
			t.Errorf("new: %q; record it with go test -run Surface -update-surface", l)
		}
	}
}
