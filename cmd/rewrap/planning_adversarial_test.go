//go:build !rewrap_scanner && !rewrap_remediator && !rewrap_finder && !rewrap_agentwatch

// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

func writeJSON(t *testing.T, path string, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

const smallPlan = `{"systems": [{"id": "pay", "name": "Payments", "owner": "Priya", "patterns": ["/srv/pay"]}]}`

// A coverage gate must not pass on files that are not scans.
func TestOwnersCheckRefusesNonScans(t *testing.T) {
	dir := t.TempDir()
	planPath := filepath.Join(dir, "plan.json")
	os.WriteFile(planPath, []byte(smallPlan), 0o644)
	empty := filepath.Join(dir, "empty.json")
	os.WriteFile(empty, []byte("{}"), 0o644)
	other := filepath.Join(dir, "other.json")
	os.WriteFile(other, []byte(`{"name": "not a scan", "version": "1"}`), 0o644)
	for _, f := range []string{empty, other, planPath} {
		if r := cli(t, "", "owners", "check", "--plan", planPath, "--min-coverage", "90", f); r.code == 0 {
			t.Fatalf("%s passed the gate: %+v", filepath.Base(f), r)
		}
	}
}

// Planning counts what the scans say now: the same scan given twice, an
// older scan of the same place, or an older overlapping scan does not add
// findings.
func TestPlanningCountsLatestScansOnce(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "plan.json")
	os.WriteFile(cfg, []byte(smallPlan), 0o644)
	at := func(loc string) scan.Finding {
		return scan.Finding{Location: loc, Risk: algo.RiskCritical, QuantumVulnerable: true, Algorithms: []algo.Info{algo.Classify("RSA-2048")}}
	}
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	old := writeJSON(t, filepath.Join(dir, "old.json"), scan.Result{Tool: "rewrap", Source: "/srv", Finished: t0, Assessment: "complete",
		Findings: []scan.Finding{at("/srv/pay/a.pem"), at("/srv/pay/b.pem")}})
	newer := writeJSON(t, filepath.Join(dir, "new.json"), scan.Result{Tool: "rewrap", Source: "/srv/pay", Finished: t0.Add(time.Hour), Assessment: "complete",
		Findings: []scan.Finding{at("/srv/pay/a.pem")}})
	r := cli(t, "", "board", "--config", cfg, "--format", "json", old, newer, newer)
	if r.code != 0 {
		t.Fatalf("board: %+v", r)
	}
	var p struct {
		Totals struct {
			AtRisk int `json:"at_risk"`
		} `json:"totals"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &p); err != nil {
		t.Fatal(err)
	}
	if p.Totals.AtRisk != 1 {
		t.Fatalf("at risk %d, want 1 (b.pem was fixed, a.pem counted once): %s", p.Totals.AtRisk, r.stderr)
	}
	if !strings.Contains(r.stderr, "left out") {
		t.Fatalf("no note on what was left out: %s", r.stderr)
	}
}

// A supplier CBOM is imported for a vendor of the planning file, not for a
// name that matches none.
func TestImportCBOMChecksVendor(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "plan.json")
	os.WriteFile(cfg, []byte(`{"systems": [], "vendors": [{"id": "acme", "name": "Acme", "status": "unknown"}]}`), 0o644)
	bom := filepath.Join(dir, "cbom.json")
	os.WriteFile(bom, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"cryptographic-asset","bom-ref":"a","name":"RSA-2048",
		"cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"pke","nistQuantumSecurityLevel":0}}}]}`), 0o644)
	if r := cli(t, "", "import-cbom", "--vendor", "Acme", "--config", cfg, "-o", filepath.Join(dir, "x.json"), bom); r.code == 0 || !strings.Contains(r.stderr, "not in") {
		t.Fatalf("unknown vendor accepted: %+v", r)
	}
	if r := cli(t, "", "import-cbom", "--vendor", "../evil", bom); r.code == 0 {
		t.Fatalf("vendor with a slash accepted: %+v", r)
	}
	if r := cli(t, "", "import-cbom", "--vendor", "acme", "--config", cfg, "-o", filepath.Join(dir, "ok.json"), bom); r.code != 0 {
		t.Fatalf("known vendor: %+v", r)
	}
}
