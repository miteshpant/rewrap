// SPDX-License-Identifier: FSL-1.1-ALv2

package plan

import (
	"bytes"
	"encoding/csv"
	"strings"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

func TestMemoPhase(t *testing.T) {
	for date, want := range map[string]string{
		"2026-11-01": "1 Discovery and inventory (2026-27)",
		"2027-12-31": "1 Discovery and inventory (2026-27)",
		"2028-06-30": "2 Pilots (2028)",
		"2030-12-31": "3 Key establishment, highest-risk systems (by 2030)",
		"2031-03-01": "4 Signatures, highest-risk systems (by 2031)",
		"2035-12-31": "5 Remaining systems (by 2035)",
		"2036-01-01": "After 2035",
		"":           "",
		"soon":       "",
	} {
		if got := MemoPhase(date); got != want {
			t.Errorf("%q: %q, want %q", date, got, want)
		}
	}
}

// B9: one row per system with fix or replace, the deadlines that apply,
// where the target date falls, and the TLS 1.3 requirement.
func TestFederalMigrationPlan(t *testing.T) {
	rsa := []algo.Info{algo.Classify("RSA-2048")}
	tls := func(loc, version string) scan.Finding {
		return scan.Finding{Location: loc, Format: "TLS endpoint", Algorithms: rsa, QuantumVulnerable: true, Risk: algo.RiskHigh, Migrate: scan.MigrateManual,
			Labels: map[string]string{"version": version}}
	}
	sig := scan.Finding{Location: "/srv/pay/release.sig", Format: scan.FormatCMSSignature, Algorithms: []algo.Info{algo.Classify("RSA-PSS")}, QuantumVulnerable: true, Migrate: scan.MigrateManual}
	pgp := scan.Finding{Location: "/srv/hr/payroll.gpg", Format: scan.FormatOpenPGP, Algorithms: rsa, QuantumVulnerable: true, Migrate: scan.MigrateWithKey}
	res := &scan.Result{Findings: []scan.Finding{
		tls("tls://pay.agency.gov:443", "TLS 1.2"), tls("tls://pay-api.agency.gov:443", "TLS 1.3"), sig,
		pgp,
		tls("tls://fax.agency.gov:443", "TLS 1.2"),
		tls("tls://wiki.agency.gov:443", "TLS 1.3"),
		{Location: "/srv/crm/key.pem", Format: scan.FormatPrivateKey, Algorithms: rsa, QuantumVulnerable: true, Migrate: scan.MigrateManual},
	}}
	systems := []System{
		{ID: "pay", Name: "Payments", HVA: "yes", FIPS199: "high", FISMAID: "AG-001", TargetDate: "2031-06-30", Owner: "Priya", Patterns: []string{"host:pay.agency.gov", "host:pay-api.agency.gov", "/srv/pay/"}},
		{ID: "hr", Name: "HR", FIPS199: "moderate", TargetDate: "2029-12-31", Patterns: []string{"/srv/hr/"}},
		{ID: "fax", Name: "Fax gateway", FIPS199: "moderate", PQCSupport: "no", Patterns: []string{"host:fax.agency.gov"}},
		{ID: "wiki", Name: "Wiki", FIPS199: "low", TargetDate: "2033-01-01", Patterns: []string{"host:wiki.agency.gov"}},
		{ID: "crm", Name: "CRM", FIPS199: "moderate", TargetDate: "2036-06-30", Patterns: []string{"/srv/crm/"}},
		{ID: "empty", Name: "Never scanned", Patterns: []string{"host:ghost"}},
	}
	vendors := []Vendor{{ID: "acme-crm", Name: "Acme CRM", Status: "no-plan", Patterns: []string{"/srv/crm/"}}}
	rows, sum := FederalMigrationPlan([]*scan.Result{res}, systems, vendors, time.Now())
	by := map[string]MigrationRow{}
	for _, r := range rows {
		by[r.SystemID] = r
	}
	if len(rows) != 5 || rows[0].SystemID != "pay" {
		t.Fatalf("rows (high risk first, never-scanned left out): %+v", rows)
	}
	pay := by["pay"]
	if pay.RequiredKE != "2030-12-31" || pay.RequiredSig != "2031-12-31" || pay.KeyEst != 2 || pay.Signatures != 1 {
		t.Fatalf("payments deadlines and counts: %+v", pay)
	}
	if pay.Schedule != "late (required by 2030-12-31)" || pay.TargetPhase != "4 Signatures, highest-risk systems (by 2031)" {
		t.Fatalf("payments schedule: %+v", pay)
	}
	if pay.TLSVerdict != "does not meet" || pay.TLSServices != 2 || pay.TLS13 != 1 || pay.TLSLacking[0] != "tls://pay.agency.gov:443" {
		t.Fatalf("payments TLS: %+v", pay)
	}
	if pay.Disposition != DispositionReview {
		t.Fatalf("payments disposition: %+v", pay)
	}
	if hr := by["hr"]; hr.Disposition != DispositionFix || !strings.Contains(hr.Why, "Rewrap upgrades in place") || hr.RequiredKE != DeadlineOther || hr.Schedule != "on schedule" {
		t.Fatalf("hr: %+v", hr)
	}
	if fax := by["fax"]; fax.Disposition != DispositionReplace || !strings.Contains(fax.Why, "CMDB") || fax.Schedule != "no target date" {
		t.Fatalf("fax: %+v", fax)
	}
	if wiki := by["wiki"]; wiki.TLSVerdict != "meets" || wiki.TargetPhase != "5 Remaining systems (by 2035)" || wiki.Disposition != DispositionFix || !strings.Contains(wiki.Why, "configuration change") {
		t.Fatalf("wiki: %+v", wiki)
	}
	if crm := by["crm"]; crm.Disposition != DispositionReplace || !strings.Contains(crm.Why, "Acme CRM") || !strings.HasPrefix(crm.Schedule, "late") {
		t.Fatalf("crm: %+v", crm)
	}
	if sum.Systems != 5 || sum.Fix != 2 || strings.Join(sum.Replace, ",") == "" || len(sum.Review) != 1 || len(sum.TLSFail) != 2 || len(sum.Late) != 2 || len(sum.NoTarget) != 1 {
		t.Fatalf("summary: %+v", sum)
	}
	text := sum.String()
	if !strings.Contains(text, "5 systems: 2 to fix in place, 2 to replace, 1 to review.") || !strings.Contains(text, "TLS services without TLS 1.3 (2)") {
		t.Fatalf("summary text:\n%s", text)
	}

	var b bytes.Buffer
	if err := WriteMigrationCSV(&b, rows); err != nil {
		t.Fatal(err)
	}
	recs, err := csv.NewReader(&b).ReadAll()
	if err != nil || len(recs) != 6 || len(recs[0]) != len(MigrationCSVHeader) || recs[1][2] != "Payments" || recs[1][8] != "Review" {
		t.Fatalf("csv: %v %v", recs, err)
	}
}

func TestImportPQCSupport(t *testing.T) {
	csv := "Application,Owner,Host name,PQC capable\nFax,Ann,fax-01,yes\nFax,Ann,fax-02,no\nWiki,Bo,wiki-01,yes\n"
	im, err := Import([]byte(csv), ImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if system(t, im.Systems, "fax").PQCSupport != "no" || system(t, im.Systems, "wiki").PQCSupport != "yes" {
		t.Fatalf("pqc_support: %+v", im.Systems)
	}
	bad := Config{Systems: []System{{ID: "x", Name: "X", Patterns: []string{"/x"}, PQCSupport: "maybe"}}}
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "pqc_support") {
		t.Fatalf("validate: %v", err)
	}
}
