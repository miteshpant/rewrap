// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"testing"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/server/api"
)

// Review SRV-4: servers sharing a database have their own clocks. A scan
// stored by a server whose clock is behind the one that stored the
// previous scan must still be its source's newest, and the findings index
// must not be left empty for the source.
func TestClockSkewKeepsNewestScanAndIndex(t *testing.T) {
	h := newHarness(t)
	old := sampleScan("/srv/data", algo.RiskHigh)
	old.Findings[0].Location = "/srv/data/old.pem"
	if _, err := h.s.ImportScan("ci", old); err != nil {
		t.Fatal(err)
	}
	// As if stored by a server whose clock runs an hour ahead.
	ahead := time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
	h.s.DB().Exec(`UPDATE scans SET finished = ?`, ahead)
	fresh := sampleScan("/srv/data", algo.RiskCritical)
	fresh.Findings[0].Location = "/srv/data/new.pem"
	id, err := h.s.ImportScan("ci", fresh)
	if err != nil {
		t.Fatal(err)
	}
	var ov api.Overview
	h.json("GET", "/api/v1/overview", admin, nil, &ov, 200)
	if len(ov.Latest) != 1 || ov.Latest[0].ID != id {
		t.Fatalf("newest scan of the source: %+v, want %s", ov.Latest, id)
	}
	var inv []scan.Finding
	h.json("GET", "/api/v1/inventory", admin, nil, &inv, 200)
	if len(inv) == 0 || inv[0].Location != "/srv/data/new.pem" {
		t.Fatalf("inventory after an upload on a slower clock: %+v", inv)
	}
}

func TestNextFinished(t *testing.T) {
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	for _, newest := range []string{"2026-12-24T09:00:00Z", "2026-12-24T11:00:00Z", "2026-12-24T11:00:00.5Z",
		"2026-12-24T10:00:00Z", "2026-12-24T10:00:00.000001Z", now.Format(finishedFormat)} {
		if got := nextFinished(now, newest).Format(finishedFormat); got <= newest {
			t.Errorf("after %q: %q does not sort later", newest, got)
		}
	}
	if got := nextFinished(now, ""); !got.Equal(now) {
		t.Errorf("first scan: %v", got)
	}
}
