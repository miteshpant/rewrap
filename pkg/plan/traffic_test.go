// SPDX-License-Identifier: FSL-1.1-ALv2

package plan

import (
	"bytes"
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
	s := TrafficByApplication(cov, systems)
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
	if TrafficByApplication(nil, systems) != nil {
		t.Error("no coverage should give no summary")
	}
}
