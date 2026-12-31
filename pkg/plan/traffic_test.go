// SPDX-License-Identifier: FSL-1.1-ALv2

package plan

import (
	"bytes"
	"math"
	"strings"
	"testing"

	"github.com/miteshpant/rewrap/pkg/scan"
)

// Phase H6b: traffic services are grouped by the application that claims
// them, lowest post-quantum share first, and the board report says so.
func TestTrafficByApplication(t *testing.T) {
	c := func(pq, classical, failed int) scan.CoverageCounts {
		return scan.CoverageCounts{Connections: pq + classical, PQ: pq, Classical: classical, Failed: failed}
	}
	cov := &scan.TrafficCoverage{
		Total: c(13, 9, 3),
		Services: []scan.ServiceCoverage{
			{Location: "tls://portal.example.com:443", CoverageCounts: c(8, 2, 3)},
			{Location: "tls://api.example.com:443", CoverageCounts: c(4, 1, 0)},
			{Location: "tls://legacy.example.com:443", CoverageCounts: c(0, 5, 0)},
			{Location: "tls://unknown.example.com:443", CoverageCounts: c(1, 1, 0)},
		},
		SuspectPaths: []scan.SuspectPath{{Client: "10.20.4.0/24", Service: "tls://portal.example.com:443"}},
	}
	systems := []System{
		{ID: "web", Name: "Web shop", Owner: "web@example.com", Patterns: []string{"tls://portal.example.com", "tls://api.example.com"}},
		{ID: "legacy", Name: "Legacy billing", Patterns: []string{"tls://legacy.example.com"}},
		{ID: "unseen", Name: "Unseen", Patterns: []string{"tls://nothing.example.com"}},
	}
	s := TrafficByApplication(cov, systems, 0)
	if len(s.Applications) != 2 || s.Applications[0].System != "legacy" || *s.Applications[0].Share != 0 {
		t.Fatalf("applications: %+v", s.Applications)
	}
	web := s.Applications[1]
	if web.Services != 2 || web.PQ != 12 || web.Classical != 3 || web.Failed != 3 || web.SuspectPaths != 1 || int(*web.Share) != 80 {
		t.Fatalf("web shop: %+v", web)
	}
	if s.Unowned != c(1, 1, 0) || s.SuspectPaths != 1 {
		t.Fatalf("unowned %+v, paths %d", s.Unowned, s.SuspectPaths)
	}
	var b bytes.Buffer
	if err := Board(&b, &Plan{Traffic: s}, BoardOptions{Organization: "Example Corp"}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Real traffic", "59.1%</b> of connections", "13 of 22", "1 network path(s) may drop", "Web shop", "80%", "Legacy billing"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("board report lacks %q", want)
		}
	}
	if TrafficByApplication(nil, systems, 0) != nil {
		t.Error("no coverage should give no summary")
	}
}

// Phase H7: targets come from an application's min_pq_share, else the
// plan's traffic_min_share; a share not known is below target; out of
// range targets are refused.
func TestTrafficTargets(t *testing.T) {
	c := func(pq, classical, unknown int) scan.CoverageCounts {
		return scan.CoverageCounts{Connections: pq + classical + unknown, PQ: pq, Classical: classical, Unknown: unknown}
	}
	cov := &scan.TrafficCoverage{Total: c(13, 7, 2), Services: []scan.ServiceCoverage{
		{Location: "tls://shop.example.com:443", CoverageCounts: c(8, 2, 0)}, // 80%, own target 90
		{Location: "tls://old.example.com:443", CoverageCounts: c(5, 5, 0)},  // 50%, plan target 50
		{Location: "tls://dark.example.com:443", CoverageCounts: c(0, 0, 2)}, // not known
	}}
	systems := []System{
		{ID: "shop", Name: "Shop", MinPQShare: 90, Patterns: []string{"tls://shop.example.com"}},
		{ID: "old", Name: "Old", Patterns: []string{"tls://old.example.com"}},
		{ID: "dark", Name: "Dark", Patterns: []string{"tls://dark.example.com"}},
	}
	s := TrafficByApplication(cov, systems, 50)
	got := map[string]AppTraffic{}
	for _, a := range s.Applications {
		got[a.System] = a
	}
	if a := got["shop"]; *a.Target != 90 || !a.BelowTarget {
		t.Errorf("shop: %+v", a)
	}
	if a := got["old"]; *a.Target != 50 || a.BelowTarget {
		t.Errorf("old (exactly on target): %+v", a)
	}
	if a := got["dark"]; !a.BelowTarget {
		t.Errorf("dark (share not known): %+v", a)
	}
	if s.BelowTarget != 2 {
		t.Errorf("below target: %d", s.BelowTarget)
	}
	if none := TrafficByApplication(cov, systems[1:], 0); none.BelowTarget != 0 || none.Applications[0].Target != nil {
		t.Errorf("no target: %+v", none)
	}
	for _, bad := range []Config{{TrafficMinShare: 101}, {TrafficMinShare: math.NaN()}, {Systems: []System{{ID: "x", Name: "X", MinPQShare: math.NaN(), Patterns: []string{"/x/"}}}}, {Systems: []System{{ID: "x", Name: "X", MinPQShare: -1, Patterns: []string{"/x/"}}}}} {
		if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "percent") {
			t.Errorf("accepted %+v: %v", bad, err)
		}
	}
}
