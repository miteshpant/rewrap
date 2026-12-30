// SPDX-License-Identifier: FSL-1.1-ALv2

package netscan

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/pkg/demo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

// Phase H8: the demo's traffic log gives the numbers its documentation
// promises: 182 of 321 connections post-quantum, 36 failed handshakes,
// the branch network as the one suspect path, the legacy service at 0%.
func TestDemoTrafficLog(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "ssl.log"), demo.TrafficLog(time.Date(2026, 12, 28, 15, 0, 0, 0, time.UTC)), 0o644)
	res, err := ImportLogs([]string{dir}, scan.Options{SecrecyYears: 10})
	if err != nil {
		t.Fatal(err)
	}
	c := res.TrafficCoverage
	if c.Total != (scan.CoverageCounts{Connections: 321, PQ: 182, Classical: 139, Failed: 36}) {
		t.Fatalf("total %+v", c.Total)
	}
	if len(c.SuspectPaths) != 1 || c.SuspectPaths[0].Client != "10.20.4.0/24" || c.SuspectPaths[0].Service != "tls://portal.example.com:443" || c.SuspectPaths[0].Confidence != "high" {
		t.Fatalf("suspect paths %+v", c.SuspectPaths)
	}
	if c.Services[0].Location != "tls://legacy.example.com:443" || c.Services[0].PQ != 0 {
		t.Fatalf("worst service %+v", c.Services[0])
	}
	if len(c.Days) != 3 || c.Days[0].Date != "2026-12-28" || c.From.Hour() != 8 {
		t.Fatalf("days %+v from %v", c.Days, c.From)
	}
	if s0, _ := c.Days[0].Share(); func() bool { s2, _ := c.Days[2].Share(); return s2 <= s0 }() {
		t.Error("the share should rise across the three days")
	}
}
