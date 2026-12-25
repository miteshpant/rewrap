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

// An import never overwrites a system written by hand: same name, the
// hand-written values stay and the import fills gaps; another name with
// the same id, the import gets its own id.
func TestImportKeepsHandWrittenSystems(t *testing.T) {
	c := &Config{Systems: []System{
		{ID: "payments", Name: "Payments", Owner: "Hand Owner", Team: "Hand Team", FISMAID: "F-1", Patterns: []string{"/srv/pay"}, TargetDate: "2027-01-01"},
		{ID: "hr", Name: "Human Resources (legacy)", Owner: "Ann", Patterns: []string{"host:hr-old"}},
	}}
	im, err := Import([]byte("application,owner,team,host\nPayments,CMDB Owner,,pay01\nHR,Bob,People,hr01\n"), ImportOptions{Source: "import: cmdb.csv"})
	if err != nil {
		t.Fatal(err)
	}
	m, r := MergeReport(c, im.Systems, "import: cmdb.csv")
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	pay := system(t, m.Systems, "payments")
	if pay.Owner != "Hand Owner" || pay.Team != "Hand Team" || pay.FISMAID != "F-1" || pay.TargetDate != "2027-01-01" || !contains(pay.Patterns, "/srv/pay") || !contains(pay.Patterns, "host:pay01") {
		t.Fatalf("hand-written payments overwritten: %+v", pay)
	}
	hr := system(t, m.Systems, "hr")
	if hr.Name != "Human Resources (legacy)" || hr.Owner != "Ann" || contains(hr.Patterns, "host:hr01") {
		t.Fatalf("hand-written hr overwritten: %+v", hr)
	}
	var other *System
	for i := range m.Systems {
		if m.Systems[i].Name == "HR" {
			other = &m.Systems[i]
		}
	}
	if other == nil || other.ID == "hr" || other.Owner != "Bob" {
		t.Fatalf("imported HR: %+v", other)
	}
	if len(r.Warnings) < 2 {
		t.Fatalf("no warnings: %v", r.Warnings)
	}
	// Importing again changes nothing and loses nothing.
	m2, _ := MergeReport(m, im.Systems, "import: cmdb.csv")
	if len(m2.Systems) != len(m.Systems) || system(t, m2.Systems, "payments").Owner != "Hand Owner" {
		t.Fatalf("second import: %+v", m2.Systems)
	}
}

// Names in other scripts, or that differ only in letters an ASCII id
// drops, stay distinct applications.
func TestImportNonLatinNamesStayDistinct(t *testing.T) {
	csv := "application,owner,host\nПлатежи,Иван,pay01\nКадры,Ольга,hr01\n支付系统,王伟,cn01\nCafé,Zoé,cafe01\nCaf,Max,caf01\nплатежи,Иван,pay02\n=cmd|' /C calc'!A0,Eve,evil01\n"
	im, err := Import([]byte(csv), ImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(im.Systems) != 6 {
		t.Fatalf("%d systems: %+v", len(im.Systems), im.Systems)
	}
	ids := map[string]bool{}
	for _, s := range im.Systems {
		if ids[s.ID] || s.ID == "" || s.ID == "app" {
			t.Fatalf("id %q reused or empty: %+v", s.ID, im.Systems)
		}
		ids[s.ID] = true
		for _, r := range s.ID {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				t.Fatalf("id %q is not plain ASCII", s.ID)
			}
		}
		if s.Name == "Платежи" && len(s.Patterns) != 2 {
			t.Fatalf("rows of one application split: %+v", s)
		}
	}
	// The same export gives the same ids.
	again, _ := Import([]byte(csv), ImportOptions{})
	for i := range im.Systems {
		if again.Systems[i].ID != im.Systems[i].ID {
			t.Fatalf("ids change between imports: %s %s", again.Systems[i].ID, im.Systems[i].ID)
		}
	}
	c := &Config{}
	c, _, _, _ = Merge(c, im.Systems, "import: x")
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

// A second, different export imported under the same name (two files
// called cmdb.csv, or the server's default name) does not remove the
// first one's applications.
func TestImportUnderSameNameKeepsOtherExport(t *testing.T) {
	a, _ := Import([]byte("application,owner,host\nPayments,Priya,pay01\nHR,Tom,hr01\n"), ImportOptions{})
	b, _ := Import([]byte("application,owner,host\nWarehouse,Lee,wh01\n"), ImportOptions{})
	c, _, _, _ := Merge(&Config{}, a.Systems, "import: cmdb.csv")
	c, r := MergeReport(c, b.Systems, "import: cmdb.csv")
	if r.Removed != 0 || r.Kept != 2 || len(c.Systems) != 3 || len(r.Warnings) == 0 {
		t.Fatalf("other export removed: %+v %+v", r, c.Systems)
	}
	// A newer copy of the first export still removes what is gone from it.
	a2, _ := Import([]byte("application,owner,host\nPayments,Priya,pay01\n"), ImportOptions{})
	c, r = MergeReport(c, a2.Systems, "import: cmdb.csv")
	if r.Removed == 0 {
		t.Fatalf("newer export did not replace: %+v %+v", r, c.Systems)
	}
}

// A system nobody classified must not rank below a finding no system
// claims: both are assumed to need ten years of secrecy.
func TestUnclassifiedSystemScoresAsUnowned(t *testing.T) {
	fd := scan.Finding{Location: "/srv/x/key.pem", Risk: algo.RiskCritical, QuantumVulnerable: true}
	owned := Score(fd, &System{ID: "x", Name: "X"})
	unowned := Score(fd, nil)
	if owned.Score < unowned.Score {
		t.Fatalf("unclassified system %d < unowned %d", owned.Score, unowned.Score)
	}
	if pub := Score(fd, &System{ID: "p", Name: "P", Classification: "public"}); pub.Score >= owned.Score {
		t.Fatalf("public %d not below unclassified %d", pub.Score, owned.Score)
	}
}

func TestLatestScansKeepsNewestOnce(t *testing.T) {
	at := func(loc string) scan.Finding {
		return scan.Finding{Location: loc, Risk: algo.RiskHigh, QuantumVulnerable: true}
	}
	t0 := now
	old := &scan.Result{Source: "/srv", Host: "web01", Finished: t0, Findings: []scan.Finding{at("/srv/pay/a"), at("/srv/hr/b")}}
	again := &scan.Result{Source: "/srv", Host: "web01", Finished: t0.Add(-time.Hour), Findings: []scan.Finding{at("/srv/pay/a"), at("/srv/old/c")}}
	narrow := &scan.Result{Source: "/srv/pay", Host: "web01", Finished: t0.Add(time.Hour)}
	otherHost := &scan.Result{Source: "/srv", Host: "web02", Finished: t0, Findings: []scan.Finding{at("/srv/pay/a")}}
	kept, notes := LatestScans([]*scan.Result{old, again, narrow, otherHost})
	n := 0
	for _, r := range kept {
		n += len(r.Findings)
	}
	// /srv/hr/b on web01 and /srv/pay/a on web02.
	if len(kept) != 3 || n != 2 || len(notes) == 0 || len(old.Findings) != 2 {
		t.Fatalf("kept %d scans, %d findings, notes %v", len(kept), n, notes)
	}
}

// Exceptions name one place: patterns that would cover a whole kind of
// place or a top folder are refused, and host: and bucket: exceptions
// match as system patterns do.
func TestExceptionPatterns(t *testing.T) {
	for _, p := range []string{"*", "/", "s3://", "tls:", "tls:*", "host:*", "host:", "bucket:*", "/tmp*", "/*", "/t?p/x", `C:\*`, "C:/Users*", "ssh://*", " /tmp* "} {
		if !blanket(p) {
			t.Errorf("%q accepted", p)
		}
	}
	for _, p := range []string{"/tmp/build/key.pem", "/srv/pay*", "tls://pay.corp:443", "tls://*.corp.example.com", "host:db01", "host:pay*", "bucket:logs", "s3://logs/2024/", `C:\Data\app\*`} {
		if blanket(p) {
			t.Errorf("%q refused", p)
		}
	}
	exp := now.AddDate(0, 1, 0).Format(dateLayout)
	ex := []Exception{{ID: "e1", Pattern: "host:legacy-db", Reason: "vendor", Approver: "ciso", Expires: exp}}
	c := Config{Exceptions: ex}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	p := Build([]*scan.Result{{Source: "tls://legacy-db.corp:443", Findings: []scan.Finding{{Location: "tls://legacy-db.corp:443", Risk: algo.RiskHigh, QuantumVulnerable: true}}},
		{Source: "/var/lib", Host: "legacy-db", Findings: []scan.Finding{{Location: "/var/lib/k.pem", Risk: algo.RiskHigh, QuantumVulnerable: true}}}}, nil, ex, now)
	if p.Totals.Excepted != 2 || p.Totals.AtRisk != 0 {
		t.Fatalf("host: exception not applied: %+v", p.Totals)
	}
}

// Glob patterns are compiled once, not for every finding.
func TestGlobPatternsCompiledOnce(t *testing.T) {
	matches("/srv/pay*/keys/?.pem", "/srv/payroll/keys/a.pem")
	allocs := testing.AllocsPerRun(100, func() {
		if ok, _ := matches("/srv/pay*/keys/?.pem", "/srv/payroll/keys/a.pem"); !ok {
			t.Fatal("no match")
		}
	})
	if allocs > 2 {
		t.Fatalf("%v allocations per match: the glob is compiled each time", allocs)
	}
	if ok, _ := matches("a.b*", "axb"); ok {
		t.Fatal("a dot in a pattern matched any character")
	}
}

// No cell of the board CSV can start a formula, whichever field the value
// came from.
func TestBoardCSVNeutralizesEveryCell(t *testing.T) {
	evil := "=cmd|' /C calc'!A0"
	sys := []System{{ID: evil, Name: evil, Owner: "+evil", Patterns: []string{"/srv/x"}}}
	exp := now.AddDate(0, 1, 0).Format(dateLayout)
	ex := []Exception{{ID: "@SUM(1+1)", Pattern: "/srv/x/excepted.pem", Reason: "r", Approver: "a", Expires: exp}}
	vs := []Vendor{{ID: "-2+3", Name: "v", Status: "unknown", Patterns: []string{"/srv/x/vendor"}}}
	fs := []scan.Finding{
		{Location: "/srv/x/excepted.pem", Format: "\t=1+1", Migrate: "\r=2", Risk: algo.RiskHigh, QuantumVulnerable: true},
		{Location: "/srv/x/vendor/k", Format: "=HYPERLINK(\"http://x\")", Risk: algo.RiskHigh, QuantumVulnerable: true},
	}
	p := Build([]*scan.Result{{Source: "/srv", Findings: fs}}, sys, ex, now, vs...)
	var b bytes.Buffer
	if err := CSV(&b, p); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&b).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows[1:] {
		for i, c := range row {
			if c != "" && strings.ContainsRune("=+-@\t\r", rune(c[0])) {
				t.Fatalf("column %s starts a formula: %q", rows[0][i], c)
			}
		}
	}
}

// A configuration change is described, not only counted: an exception
// extended by a year must be visible in the audit trail.
func TestDiffConfigShowsExceptionEdits(t *testing.T) {
	old := &Config{Systems: []System{{ID: "pay", Name: "Pay", Owner: "a", Patterns: []string{"/srv/pay"}}},
		Exceptions: []Exception{{ID: "e1", Pattern: "/srv/pay/k.pem", Reason: "r", Approver: "ciso", Expires: "2027-01-01"}}}
	cur := &Config{Systems: []System{{ID: "pay", Name: "Pay", Owner: "b", Patterns: []string{"/srv/pay", "/srv/pay2"}}},
		Exceptions: []Exception{{ID: "e1", Pattern: "/srv/pay/*", Reason: "r", Approver: "ciso", Expires: "2027-12-01"}, {ID: "e2", Pattern: "/x/y", Reason: "=cmd", Approver: "me", Expires: "2027-02-01"}}}
	got := strings.Join(DiffConfig(old, cur), "\n")
	for _, want := range []string{`exception "e1" changed: pattern "/srv/pay/k.pem" → "/srv/pay/*"; expires "2027-01-01" → "2027-12-01"`, `exception "e2" added`, `approver "me"`, `owner "a" → "b"`, "patterns added /srv/pay2"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in:\n%s", want, got)
		}
	}
	if d := DiffConfig(cur, cur); len(d) != 0 {
		t.Fatalf("no change described as %v", d)
	}
}

// No system may claim everything, and an owner of "TBD" is no owner.
func TestCatchAllSystemsAndPlaceholderOwners(t *testing.T) {
	for _, p := range []string{"*", "/", "/*", "**", "file:///", "file://*"} {
		c := Config{Systems: []System{{ID: "all", Name: "All", Patterns: []string{p}}}}
		if err := c.Validate(); err == nil {
			t.Errorf("system pattern %q accepted", p)
		}
	}
	// A whole kind of place is one team's, not everything: the team that
	// owns every network endpoint, or every bucket.
	for _, p := range []string{"tls://", "ssh://", "k8s://", "s3://", "tls:"} {
		c := Config{Systems: []System{{ID: "edge", Name: "Edge", Patterns: []string{p}}}}
		if err := c.Validate(); err != nil {
			t.Errorf("system pattern %q refused: %v", p, err)
		}
	}
	c := Config{Systems: []System{{ID: "data", Name: "Data", Patterns: []string{"/data*", "host:db*"}}}}
	if err := c.Validate(); err != nil {
		t.Fatalf("specific patterns refused: %v", err)
	}
	sys := []System{{ID: "a", Name: "A", Owner: "TBD", Patterns: []string{"/srv/a"}}, {ID: "b", Name: "B", Owner: " n/a ", Patterns: []string{"/srv/b"}},
		{ID: "c", Name: "C", Owner: "Priya", Patterns: []string{"/srv/c"}}}
	at := func(loc string) scan.Finding {
		return scan.Finding{Location: loc, Risk: algo.RiskHigh, QuantumVulnerable: true}
	}
	p := Build([]*scan.Result{{Source: "/srv", Findings: []scan.Finding{at("/srv/a/k"), at("/srv/b/k"), at("/srv/c/k")}}}, sys, nil, now)
	if p.Totals.Owned != 1 || p.Totals.OwnerCoverage != 33 {
		t.Fatalf("placeholder owners counted: %+v", p.Totals)
	}
	im, err := Import([]byte("application,owner,host\nA,TBD,a01\nB,Unknown,b01\nC,Priya,c01\n"), ImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range im.Systems {
		if s.Name != "C" && s.Owner != "" {
			t.Fatalf("placeholder owner imported: %+v", s)
		}
	}
}

// A planning file written before broad patterns were refused still loads:
// only those patterns are left out, with a warning each.
func TestOldPlanningFileWithBroadPatternsLoads(t *testing.T) {
	b := []byte(`{"systems":[{"id":"pay","name":"Pay","patterns":["/srv/pay"]},{"id":"all","name":"All","patterns":["*"]}],
	"exceptions":[{"id":"EX-1","pattern":"tls:","reason":"r","approver":"a","expires":"` + time.Now().AddDate(0, 1, 0).Format("2006-01-02") + `"}]}`)
	if _, err := ParseConfig(b); err == nil {
		t.Fatal("ParseConfig accepted broad patterns")
	}
	c, warn, err := LoadConfig(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Systems) != 1 || c.Systems[0].ID != "pay" || len(c.Exceptions) != 0 || len(warn) != 3 {
		t.Fatalf("%+v %v", c, warn)
	}
	if _, _, err := LoadConfig([]byte(`{"systems":[{"id":"x","patterns":["/a"]}]}`)); err == nil {
		t.Fatal("other errors still fail")
	}
}
