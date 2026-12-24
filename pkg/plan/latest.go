// SPDX-License-Identifier: FSL-1.1-ALv2

package plan

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/miteshpant/rewrap/pkg/scan"
)

// LatestScans keeps what a set of saved scans says now, as the server's
// inventory does, so nothing is counted twice:
//
//   - of several scans of the same place (source and host), only the
//     newest is kept (the same file given twice counts once);
//   - a finding an older scan reported inside a place a newer complete
//     scan covered is left out: the newer scan looked there;
//   - the same finding in several overlapping scans counts once.
//
// Scans with no finish time are ordered as given (later is newer). The
// results passed in are not changed. Notes say what was left out.
func LatestScans(results []*scan.Result) ([]*scan.Result, []string) {
	type entry struct {
		r   *scan.Result
		pos int
	}
	es := make([]entry, len(results))
	for i, r := range results {
		es[i] = entry{r, i}
	}
	newer := func(a, b entry) bool { // a is newer than b
		if !a.r.Finished.Equal(b.r.Finished) {
			return a.r.Finished.After(b.r.Finished)
		}
		return a.pos > b.pos
	}
	sort.SliceStable(es, func(i, j int) bool { return newer(es[i], es[j]) })
	var notes []string
	seenPlace := map[string]bool{}
	seenFinding := map[string]bool{}
	type root struct{ source, host string }
	var roots []root // complete scans already kept, newest first
	kept := make([]entry, 0, len(es))
	for _, e := range es {
		r := e.r
		place := strings.ToLower(r.Host) + "\x00" + r.Source
		if seenPlace[place] {
			notes = append(notes, fmt.Sprintf("an older scan of %s%s was left out: a newer one was given", r.Source, onHost(r.Host)))
			continue
		}
		seenPlace[place] = true
		out := *r
		out.Findings = make([]scan.Finding, 0, len(r.Findings))
		dropped := 0
		for _, f := range r.Findings {
			id := findingID(r.Host, f)
			if seenFinding[id] {
				dropped++
				continue
			}
			superseded := false
			for _, n := range roots {
				if strings.EqualFold(n.host, r.Host) && rootHolds(n.source, f.Location) {
					superseded = true
					break
				}
			}
			if superseded {
				dropped++
				continue
			}
			seenFinding[id] = true
			out.Findings = append(out.Findings, f)
		}
		if dropped > 0 {
			notes = append(notes, fmt.Sprintf("%d finding(s) of the scan of %s%s were left out: a newer scan covered them", dropped, r.Source, onHost(r.Host)))
		}
		if Complete(r) && r.Source != "" {
			roots = append(roots, root{r.Source, r.Host})
		}
		kept = append(kept, entry{&out, e.pos})
	}
	// Back in the order given.
	sort.SliceStable(kept, func(i, j int) bool { return kept[i].pos < kept[j].pos })
	res := make([]*scan.Result, len(kept))
	for i, e := range kept {
		res[i] = e.r
	}
	return res, notes
}

func onHost(h string) string {
	if h == "" {
		return ""
	}
	return " on " + h
}

// findingID identifies a finding across scans.
func findingID(host string, f scan.Finding) string {
	var b strings.Builder
	b.WriteString(strings.ToLower(host))
	for _, s := range []string{f.Location, strconv.Itoa(f.Line), f.Format, f.Detail} {
		b.WriteByte(0)
		b.WriteString(s)
	}
	for _, a := range f.Algorithms {
		b.WriteByte(0)
		b.WriteString(a.Name)
	}
	return b.String()
}

// rootHolds reports whether a scan of root looked at loc.
func rootHolds(root, loc string) bool {
	root = strings.TrimRight(root, "/\\")
	return root != "" && prefixAtBoundary(loc, root)
}
