package plan

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

var now = time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)

func f(loc string, risk algo.Risk, qv bool, migrate string) scan.Finding {
	return scan.Finding{Location: loc, Format: "OpenPGP message", Risk: risk, QuantumVulnerable: qv, Migrate: migrate,
		Algorithms: []algo.Info{algo.Classify("RSA")}}
}

func systems() []System {
	return []System{
		{ID: "payroll", Name: "Payroll database", Owner: "alice@example.com", Classification: "restricted", SecrecyYears: 25,
			Exposure: "backup", Patterns: []string{"s3://backups/payroll/"}, TargetDate: "2027-06-30"},
		{ID: "web", Name: "Public website", Owner: "bob@example.com", Classification: "public", SecrecyYears: 1,
			Exposure: "internet", Patterns: []string{"tls://www.example.com*"}, TargetDate: "2026-11-30"},
	}
}

func TestMatch(t *testing.T) {
	ss := systems()
	if s := Match("s3://backups/payroll/2019/a.gpg", ss); s == nil || s.ID != "payroll" {
		t.Fatalf("prefix match: %v", s)
	}
	if s := Match("tls://www.example.com:443", ss); s == nil || s.ID != "web" {
		t.Fatalf("glob match: %v", s)
	}
	if s := Match("/srv/other", ss); s != nil {
		t.Fatalf("unexpected match %v", s)
	}
}

func TestScoreIsExplainedAndOrdered(t *testing.T) {
	ss := systems()
	payroll := Score(f("s3://backups/payroll/x.gpg", algo.RiskHigh, true, scan.MigrateWithKey), &ss[0])
	web := Score(f("tls://www.example.com:443", algo.RiskHigh, true, scan.MigrateManual), &ss[1])
	if payroll.Score <= web.Score {
		t.Fatalf("restricted 25-year data should outrank a public site: %d vs %d", payroll.Score, web.Score)
	}
	if len(payroll.Factors) < 4 {
		t.Fatalf("score not explained: %+v", payroll.Factors)
	}
	total := 0
	for _, x := range payroll.Factors {
		total += x.Points
		if x.Why == "" {
			t.Fatalf("factor without explanation: %+v", x)
		}
	}
	if total != payroll.Score && payroll.Score != 100 {
		t.Fatalf("factors (%d) do not add up to the score (%d)", total, payroll.Score)
	}
	quick := Score(f("s3://backups/payroll/y.rwp", algo.RiskHigh, true, scan.MigrateRewrap), &ss[0])
	if quick.Score <= payroll.Score {
		t.Fatal("header-only rewraps (quick wins) should rank above equal-risk manual work")
	}
	safe := Score(f("s3://backups/payroll/z.rwp", algo.RiskNone, false, scan.MigrateRewrap), &ss[0])
	if safe.Score != 0 {
		t.Fatalf("risk-free finding scored %d", safe.Score)
	}
	if Score(f("/x", algo.RiskHigh, true, scan.MigrateManual), nil).Score == 0 {
		t.Fatal("unassigned findings must still be scored")
	}
}

func TestBuild(t *testing.T) {
	res := &scan.Result{Findings: []scan.Finding{
		f("s3://backups/payroll/a.gpg", algo.RiskCritical, true, scan.MigrateWithKey),
		f("s3://backups/payroll/b.rwp", algo.RiskNone, false, scan.MigrateRewrap),
		f("s3://backups/payroll/c.gpg", algo.RiskHigh, true, scan.MigrateWithKey),
		f("tls://www.example.com:443", algo.RiskHigh, true, scan.MigrateManual),
		f("/srv/unknown/k.pem", algo.RiskHigh, true, scan.MigrateManual),
		f("s3://backups/payroll/legacy.zip", algo.RiskCritical, false, scan.MigrateWithKey),
	}}
	exceptions := []Exception{
		{ID: "ex1", Pattern: "s3://backups/payroll/legacy.zip", Reason: "vendor format, replaced in Q2", Approver: "ciso@example.com", Expires: "2027-03-31"},
		{ID: "ex2", Pattern: "/srv/old/", Reason: "expired", Approver: "ciso@example.com", Expires: "2026-01-01"},
	}
	p := Build([]*scan.Result{res}, systems(), exceptions, now)
	if p.Totals.Findings != 6 || p.Totals.AtRisk != 4 || p.Totals.Ready != 1 || p.Totals.Excepted != 1 || p.Totals.Unassigned != 1 {
		t.Fatalf("totals %+v", p.Totals)
	}
	var payroll, web *SystemStatus
	for i := range p.Systems {
		switch p.Systems[i].System.ID {
		case "payroll":
			payroll = &p.Systems[i]
		case "web":
			web = &p.Systems[i]
		}
	}
	if payroll.AtRisk != 2 || payroll.Ready != 1 || payroll.Progress != 25 || payroll.Overdue { // 1 ready of 4: the accepted risk is not progress
		t.Fatalf("payroll %+v", payroll)
	}
	if !web.Overdue {
		t.Fatal("web is past its target date with work left and should be overdue")
	}
	if len(p.TopRisks) == 0 || p.TopRisks[0].Finding.Location != "s3://backups/payroll/a.gpg" {
		t.Fatalf("top risk %+v", p.TopRisks)
	}
	if len(p.ExpiredExceptions) != 1 || p.ExpiredExceptions[0].ID != "ex2" {
		t.Fatalf("expired exceptions %+v", p.ExpiredExceptions)
	}
}

func TestBoardReport(t *testing.T) {
	res := &scan.Result{Findings: []scan.Finding{f("s3://backups/payroll/<b>a</b>.gpg", algo.RiskCritical, true, scan.MigrateWithKey)}}
	p := Build([]*scan.Result{res}, systems(), nil, now)
	p.Trend = []TrendPoint{{Date: "2026-11-01", AtRisk: 9}, {Date: "2026-12-01", AtRisk: 1}}
	var buf bytes.Buffer
	if err := Board(&buf, p, BoardOptions{Organization: "Example Corp"}); err != nil {
		t.Fatal(err)
	}
	h := buf.String()
	for _, want := range []string{"Example Corp", "Payroll database", "alice@example.com", "2027-06-30", "Top risks", "overdue"} {
		if !strings.Contains(h, want) {
			t.Errorf("board report missing %q", want)
		}
	}
	if strings.Contains(h, "<b>a</b>") || strings.Contains(h, "https://cdn") {
		t.Fatal("board report must escape input and be self-contained")
	}
}

func TestLoadConfig(t *testing.T) {
	cfg, err := ParseConfig([]byte(`{"systems":[{"id":"a","name":"A","patterns":["/data/"],"classification":"secret"}]}`))
	if err == nil {
		t.Fatalf("invalid classification accepted: %+v", cfg)
	}
	cfg, err = ParseConfig([]byte(`{"organization":"X","systems":[{"id":"a","name":"A","patterns":["/data/"],"classification":"confidential","target_date":"2027-01-31"}],"exceptions":[{"id":"e","pattern":"/data/x","reason":"r","approver":"y","expires":"2027-01-01"}]}`))
	if err != nil || len(cfg.Systems) != 1 || len(cfg.Exceptions) != 1 {
		t.Fatalf("config %+v %v", cfg, err)
	}
	if _, err := ParseConfig([]byte(`{"systems":[{"id":"a","name":"A","patterns":["/d"],"target_date":"next year"}]}`)); err == nil {
		t.Fatal("bad date accepted")
	}
	if _, err := ParseConfig([]byte(`{"exceptions":[{"id":"e","pattern":"/x","reason":"r"}]}`)); err == nil {
		t.Fatal("exception without approver and expiry accepted")
	}
}

func TestEmptyPlanHasEmptyLists(t *testing.T) {
	b, _ := json.Marshal(Build(nil, nil, nil, now))
	if strings.Contains(string(b), "null") {
		t.Fatalf("empty plan has null lists (clients iterate them): %s", b)
	}
}

func TestVendors(t *testing.T) {
	gw := f("cbom://acme/Gateway 7/tls", algo.RiskHigh, true, scan.MigrateManual)
	gw.Labels = map[string]string{"vendor": "acme"}
	res := &scan.Result{Findings: []scan.Finding{
		gw,
		f("/opt/globex/bin/agent", algo.RiskHigh, true, scan.MigrateManual),
		f("/opt/initech/lib/libssl.so.3", algo.RiskNone, false, scan.MigrateManual),
	}}
	vendors := []Vendor{
		{ID: "acme", Name: "Acme", Status: "deployed", Contact: "pq@acme.example", LastReviewed: "2026-10-01"},
		{ID: "globex", Name: "Globex", Status: "unknown", Patterns: []string{"/opt/globex/"}, DueDate: "2026-11-01"},
		{ID: "initech", Name: "Initech", Status: "available", Patterns: []string{"/opt/initech/"}, LastReviewed: "2024-01-01"},
	}
	p := Build([]*scan.Result{res}, nil, nil, now, vendors...)
	got := map[string]VendorStatus{}
	for _, v := range p.Vendors {
		got[v.Vendor.ID] = v
	}
	if a := got["acme"]; a.AtRisk != 1 || !a.Mismatch {
		t.Fatalf("acme claims deployed but has a vulnerable finding: %+v", a)
	}
	if g := got["globex"]; g.AtRisk != 1 || !g.Overdue || !g.NoPlan {
		t.Fatalf("globex: %+v", g)
	}
	if i := got["initech"]; i.AtRisk != 0 || !i.Stale {
		t.Fatalf("initech: %+v", i)
	}
	if p.Totals.VendorsWithoutPlan != 1 {
		t.Fatalf("totals %+v", p.Totals)
	}
	for _, it := range p.Items {
		if it.Finding.Location == "/opt/globex/bin/agent" && it.Vendor != "globex" {
			t.Fatalf("item not attributed to vendor: %+v", it)
		}
	}
	var buf bytes.Buffer
	Board(&buf, p, BoardOptions{})
	for _, want := range []string{"Vendor dependencies", "Globex", "no plan", "claims deployed"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("board missing %q", want)
		}
	}
	if _, err := ParseConfig([]byte(`{"vendors":[{"id":"v","name":"V","status":"maybe"}]}`)); err == nil {
		t.Fatal("invalid vendor status accepted")
	}
}

func TestExceptionsCannotHideEverything(t *testing.T) {
	for _, pat := range []string{"*", "/", "**", "s3://", "s3://*", "?*", "tls://*", " "} {
		cfg := fmt.Sprintf(`{"exceptions":[{"id":"e","pattern":%q,"reason":"r","approver":"a","expires":"2027-01-01"}]}`, pat)
		if _, err := ParseConfig([]byte(cfg)); err == nil {
			t.Errorf("blanket exception pattern %q accepted", pat)
		}
	}
	far := time.Now().AddDate(2, 0, 0).Format("2006-01-02")
	if _, err := ParseConfig([]byte(`{"exceptions":[{"id":"e","pattern":"/data/x","reason":"r","approver":"a","expires":"` + far + `"}]}`)); err == nil {
		t.Error("exception expiring in two years accepted; the maximum is one year")
	}
	if _, err := ParseConfig([]byte(`{"exceptions":[{"id":"e","pattern":"s3://bucket/legacy/","reason":"r","approver":"a","expires":"2027-01-01"}]}`)); err != nil {
		t.Errorf("specific exception rejected: %v", err)
	}
}

func TestAcceptedRiskIsNotProgress(t *testing.T) {
	res := &scan.Result{Findings: []scan.Finding{
		f("s3://backups/payroll/a.gpg", algo.RiskCritical, true, scan.MigrateWithKey),
		f("s3://backups/payroll/b.gpg", algo.RiskCritical, true, scan.MigrateWithKey),
	}}
	ex := []Exception{{ID: "ex", Pattern: "s3://backups/payroll/", Reason: "r", Approver: "a", Expires: "2027-03-01"}}
	ss := systems()
	ss[0].TargetDate = "2026-11-01" // already past
	p := Build([]*scan.Result{res}, ss, ex, now)
	var payroll SystemStatus
	for _, s := range p.Systems {
		if s.System.ID == "payroll" {
			payroll = s
		}
	}
	if payroll.Progress != 0 || p.Totals.Progress != 0 {
		t.Fatalf("accepted risks counted as progress: system %d%%, total %d%%", payroll.Progress, p.Totals.Progress)
	}
	if !payroll.Overdue {
		t.Fatal("a system past its target date with only accepted risks left is still overdue: nothing was migrated")
	}
	var buf bytes.Buffer
	Board(&buf, p, BoardOptions{})
	if strings.Contains(buf.String(), ">done<") {
		t.Fatal("board calls a system with accepted risks done")
	}
}

func TestEmptySystemIsNoEvidence(t *testing.T) {
	p := Build(nil, systems(), nil, now)
	for _, s := range p.Systems {
		if !s.NoEvidence || s.Progress != 0 {
			t.Fatalf("system without findings: %+v", s)
		}
	}
	if p.Totals.Progress != 0 || !p.Totals.NoEvidence {
		t.Fatalf("plan without findings: %+v", p.Totals)
	}
	var buf bytes.Buffer
	Board(&buf, p, BoardOptions{})
	if !strings.Contains(buf.String(), "no evidence") || strings.Contains(buf.String(), ">done<") {
		t.Fatal("board must say 'no evidence' for systems nothing was found in")
	}
}

// B8: places several systems claim equally. Without a platform owner the
// accountable one is chosen by ID and the tie is reported as undecided; a
// Platform system decides it. Findings count once, for the accountable
// system; the others see them as shared.
func TestSharedPlaces(t *testing.T) {
	crit := scan.Finding{Location: "tls://files-01:443", Risk: algo.RiskCritical, QuantumVulnerable: true}
	res := &scan.Result{Findings: []scan.Finding{crit}}
	billing := System{ID: "billing", Name: "Billing", Owner: "Ann", Patterns: []string{"host:files-01"}}
	hr := System{ID: "hr", Name: "HR", Owner: "Tom", Patterns: []string{"host:files-01"}}
	storage := System{ID: "storage", Name: "Storage platform", Owner: "Sam", Patterns: []string{"host:files-01"}}

	p := Build([]*scan.Result{res}, []System{hr, billing}, nil, time.Now())
	if len(p.Shared) != 1 || p.Shared[0].Decided || p.Shared[0].Accountable != "billing" || strings.Join(p.Shared[0].Systems, ",") != "billing,hr" {
		t.Fatalf("undecided tie: %+v", p.Shared)
	}
	it := p.Items[0]
	if it.System != "billing" || strings.Join(it.SharedWith, ",") != "hr" {
		t.Fatalf("item: %+v", it)
	}
	if p.Totals.AtRisk != 1 {
		t.Fatalf("counted %d times", p.Totals.AtRisk)
	}
	for _, st := range p.Systems {
		switch st.System.ID {
		case "billing":
			if st.AtRisk != 1 || st.SharedAtRisk != 0 {
				t.Fatalf("billing: %+v", st)
			}
		case "hr":
			if st.AtRisk != 0 || st.SharedAtRisk != 1 {
				t.Fatalf("hr: %+v", st)
			}
		}
	}

	storage.Platform = true
	p = Build([]*scan.Result{res}, []System{hr, billing, storage}, nil, time.Now())
	if len(p.Shared) != 1 || !p.Shared[0].Decided || p.Shared[0].Accountable != "storage" || p.Shared[0].Owner != "Sam" {
		t.Fatalf("platform owner: %+v", p.Shared)
	}
	if got := p.Items[0].SharedWith; strings.Join(got, ",") != "billing,hr" {
		t.Fatalf("shared with: %v", got)
	}
	// A more specific pattern still wins outright: no tie.
	hr.Patterns = []string{"tls://files-01:443"}
	p = Build([]*scan.Result{res}, []System{hr, billing, storage}, nil, time.Now())
	if len(p.Shared) != 0 || p.Items[0].System != "hr" {
		t.Fatalf("specific pattern: %+v %+v", p.Shared, p.Items[0])
	}
}

// A plan limited to its top items counts and ranks exactly like the full
// plan: only the item list is cut.
func TestBuildSeqLimitsItemsOnly(t *testing.T) {
	var results []*scan.Result
	risks := []algo.Risk{algo.RiskNone, algo.RiskLow, algo.RiskMedium, algo.RiskHigh, algo.RiskCritical}
	for r := 0; r < 4; r++ {
		res := &scan.Result{Source: fmt.Sprintf("src%d", r)}
		for i := 0; i < 250; i++ {
			loc := fmt.Sprintf("s3://backups/payroll/%d/%d.gpg", r, i)
			if i%3 == 0 {
				loc = fmt.Sprintf("/srv/other/%d/%d.gpg", r, i)
			}
			rk := risks[(i*7+r)%len(risks)]
			res.Findings = append(res.Findings, f(loc, rk, rk != algo.RiskNone, ""))
		}
		results = append(results, res)
	}
	ex := []Exception{{ID: "EX-1", Pattern: "/srv/other/1/", Reason: "decommissioning", Approver: "ciso@example.com", Expires: "2027-12-31"}}
	full := Build(results, systems(), ex, now)
	lim := BuildSeq(func(yield func(*scan.Result) bool) {
		for _, r := range results {
			if !yield(r) {
				return
			}
		}
	}, systems(), ex, now, BuildOptions{MaxItems: 37})
	if !lim.ItemsLimited || lim.ItemsTotal != 1000 || len(lim.Items) != 37 || full.ItemsLimited || full.ItemsTotal != 1000 {
		t.Fatalf("limited=%v total=%d items=%d; full limited=%v total=%d", lim.ItemsLimited, lim.ItemsTotal, len(lim.Items), full.ItemsLimited, full.ItemsTotal)
	}
	for i := range lim.Items {
		if lim.Items[i].Finding.Location != full.Items[i].Finding.Location {
			t.Fatalf("item %d: %s, want %s", i, lim.Items[i].Finding.Location, full.Items[i].Finding.Location)
		}
	}
	a, _ := json.Marshal([]any{full.Totals, full.Systems, full.TopRisks, full.Unowned, full.Exceptions})
	b, _ := json.Marshal([]any{lim.Totals, lim.Systems, lim.TopRisks, lim.Unowned, lim.Exceptions})
	if !bytes.Equal(a, b) {
		t.Fatalf("totals, systems or top risks differ:\n%s\n%s", a, b)
	}
}

func TestLocalGap(t *testing.T) {
	for loc, want := range map[string]string{
		// Unchanged: a server's first two folders name the application.
		"/srv/payments/keys/site.key": "/srv/payments",
		"/opt/app/conf/tls.pem":       "/opt/app",
		"/srv/site.key":               "/srv/site.key",
		"/etc/ssl/private/server.key": "/etc/ssl",
		// Homes and temporary folders: as deep as the project.
		"/Users/ana/projects/api/keys/site.key":   "/Users/ana/projects/api",
		"/home/ana/src/payments/main.go:12":       "/home/ana/src/payments",
		"/Users/ana/projects/site.key":            "/Users/ana/projects",
		"/Users/ana/id_rsa":                       "/Users/ana",
		"/tmp/build/app/key.pem":                  "/tmp/build/app",
		"/var/folders/xy/abc123/T/run1/k.pem":     "/var/folders/xy/abc123/T/run1",
		"/private/var/folders/xy/ab/T/run1/k.pem": "/private/var/folders/xy/ab/T/run1",
		// Never the archive's inside.
		"/Users/ana/projects/api/bundle.zip!secrets/server.key": "/Users/ana/projects/api",
		// Windows, either separator.
		`C:\Users\ana\src\api\keys\site.key`: "C:/Users/ana/src/api",
		"C:/Users/ana/src/api/keys/site.key": "C:/Users/ana/src/api",
		`D:\apps\payments\tls.pfx`:           "D:/apps/payments",
	} {
		if got := gapKey(loc, ""); got != want {
			t.Errorf("%s: got %s, want %s", loc, got, want)
		}
	}
	// Agents' findings stay grouped by machine.
	if got := gapKey("/Users/ana/projects/api/k.pem", "Laptop-7"); got != "host:laptop-7" {
		t.Errorf("with a host: %s", got)
	}
}
