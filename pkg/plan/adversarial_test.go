package plan

import (
	"testing"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

// A system past its target date is overdue when there is no evidence it
// is done: never scanned, or a place not rescanned completely.
func TestPastTargetWithoutEvidenceIsOverdue(t *testing.T) {
	sys := []System{
		{ID: "ghost", Name: "Never scanned", Patterns: []string{"host:ghost"}, TargetDate: "2026-01-01"},
		{ID: "half", Name: "Half scanned", Patterns: []string{"host:a", "host:b"}, TargetDate: "2026-01-01"},
		{ID: "done", Name: "Done", Patterns: []string{"host:c"}, TargetDate: "2026-01-01"},
	}
	p := Build([]*scan.Result{
		{Source: "tls://a:443", Findings: []scan.Finding{{Location: "tls://a:443", Risk: algo.RiskNone}}},
		{Source: "tls://c:443", Findings: []scan.Finding{{Location: "tls://c:443", Risk: algo.RiskNone}}},
	}, sys, nil, now)
	got := map[string]SystemStatus{}
	for _, st := range p.Systems {
		got[st.System.ID] = st
	}
	if !got["ghost"].Overdue || !got["half"].Overdue || got["done"].Overdue {
		t.Fatalf("overdue: ghost %v half %v done %v", got["ghost"].Overdue, got["half"].Overdue, got["done"].Overdue)
	}
	if got["half"].Progress != 99 || got["done"].Progress != 100 || p.Totals.Overdue != 2 {
		t.Fatalf("progress half %d done %d, overdue %d", got["half"].Progress, got["done"].Progress, p.Totals.Overdue)
	}
}

// A scan that could not read everything is no evidence, even for the
// places it did read.
func TestIncompleteScanIsNoEvidence(t *testing.T) {
	sys := []System{{ID: "files", Name: "Files", Patterns: []string{"/srv/files"}}}
	partial := &scan.Result{Source: "/srv/files", Assessment: scan.AssessmentPartial, Summary: scan.Summary{Objects: 10, Errors: 3},
		Findings: []scan.Finding{{Location: "/srv/files/a.key", Risk: algo.RiskNone}}}
	p := Build([]*scan.Result{partial}, sys, nil, now)
	if p.Systems[0].UnscannedCount != 1 || p.Systems[0].Progress == 100 || p.Totals.IncompleteScans != 1 || p.Totals.Progress == 100 {
		t.Fatalf("partial scan counted as evidence: %+v %+v", p.Systems[0], p.Totals)
	}
	if p.PlaceRescanned("/srv/files") {
		t.Fatal("place rescanned by a partial scan")
	}
	full := &scan.Result{Source: "/srv", Assessment: scan.AssessmentComplete, Summary: scan.Summary{Objects: 10}}
	p = Build([]*scan.Result{full}, sys, nil, now)
	if p.Systems[0].UnscannedCount != 0 || !p.PlaceRescanned("/srv/files") || !p.PlaceRescanned("/srv/other") || p.PlaceRescanned("/opt/x") {
		t.Fatalf("a complete scan of the parent folder: %+v", p.Systems[0])
	}
}
