// SPDX-License-Identifier: FSL-1.1-ALv2

package plan

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

func mustImport(t *testing.T, file string, o ImportOptions) *Imported {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	im, err := Import(b, o)
	if err != nil {
		t.Fatal(err)
	}
	return im
}

func system(t *testing.T, systems []System, id string) System {
	t.Helper()
	for _, s := range systems {
		if s.ID == id {
			return s
		}
	}
	t.Fatalf("no system %q in %+v", id, systems)
	return System{}
}

func TestImportCSV(t *testing.T) {
	im := mustImport(t, "testdata/cmdb.csv", ImportOptions{})
	if im.Rows != 8 || im.Skipped != 1 || len(im.Systems) != 4 {
		t.Fatalf("rows %d skipped %d systems %d: %+v", im.Rows, im.Skipped, len(im.Systems), im.Systems)
	}
	pay := system(t, im.Systems, "payments-api")
	if pay.Owner != "Priya Shah" || pay.Team != "Payments Platform" || pay.Classification != "restricted" || pay.Exposure != "internet" {
		t.Fatalf("payments: %+v", pay)
	}
	want := "bucket:payments-archive host:10.0.1.11 host:10.0.1.12 host:pay-api-01.corp.example.com host:pay-api-02.corp.example.com"
	if got := strings.Join(pay.Patterns, " "); got != want {
		t.Fatalf("payments patterns:\n got %s\nwant %s", got, want)
	}
	lake := system(t, im.Systems, "data-lake")
	if strings.Join(lake.Patterns, " ") != "bucket:datalake-curated bucket:datalake-raw" {
		t.Fatalf("a cell with two buckets: %v", lake.Patterns)
	}
	hr := system(t, im.Systems, "hr-system")
	if hr.Owner != "Tom Becker" {
		t.Fatalf("owner names differing only in case are one owner: %q", hr.Owner)
	}
	var noOwner bool
	for _, w := range im.Warnings {
		noOwner = noOwner || strings.Contains(w, "Legacy VPN: no owner")
	}
	if !noOwner {
		t.Fatalf("missing owner not warned: %v", im.Warnings)
	}
	if im.Columns["app"] != "Application" || im.Columns["owner"] != "Owner" || im.Columns["team"] != "Support group" {
		t.Fatalf("columns: %v", im.Columns)
	}
}

func TestImportServiceNowJSON(t *testing.T) {
	im := mustImport(t, "testdata/servicenow.json", ImportOptions{})
	b := system(t, im.Systems, "backup-service")
	if b.Owner != "Lee Chen" || b.Team != "Storage Ops" || b.Classification != "confidential" {
		t.Fatalf("backup: %+v", b)
	}
	if !contains(b.Patterns, "host:backup-01.corp.example.com") || !contains(b.Patterns, "host:10.0.9.20") || !contains(b.Patterns, "host:backup-01") {
		t.Fatalf("backup patterns: %v", b.Patterns)
	}
	if mail := system(t, im.Systems, "corporate-email"); mail.Owner != "Sam Okafor" {
		t.Fatalf("mail: %+v", mail)
	}
}

func TestImportExplicitColumnsAndErrors(t *testing.T) {
	csv := "Svc;Who;Machines\nBilling;Kim;bill-01, bill-02\n"
	im, err := Import([]byte(csv), ImportOptions{AppColumn: "Svc", OwnerColumn: "Who", AssetColumns: []string{"Machines"}})
	if err != nil {
		t.Fatal(err)
	}
	if s := im.Systems[0]; s.Owner != "Kim" || strings.Join(s.Patterns, " ") != "bill-01 bill-02" {
		// "Machines" is not a known host column, so its values stay as written.
		t.Fatalf("explicit columns: %+v", s)
	}
	for name, in := range map[string]string{
		"empty":       "",
		"no assets":   "Application,Owner\nX,Y\n",
		"no app":      "Host,Owner\nh1,Y\n",
		"bad json":    `{"result": 3}`,
		"no wrapper":  `{"rows": []}`,
		"only header": "Application,Host\n",
	} {
		if _, err := Import([]byte(in), ImportOptions{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Import([]byte(csv), ImportOptions{AppColumn: "Nope"}); err == nil || !strings.Contains(err.Error(), "Svc") {
		t.Errorf("unknown column: %v", err)
	}
}

func TestMergeReplacesEarlierImport(t *testing.T) {
	c := &Config{Systems: []System{
		{ID: "hand-made", Name: "Hand made", Patterns: []string{"/srv/x"}},
		{ID: "hr-system", Name: "HR System", Patterns: []string{"host:old"}, TargetDate: "2027-06-30", Notes: "board item"},
		{ID: "gone", Name: "Gone", Patterns: []string{"host:gone"}, Source: "import: cmdb.csv"},
		{ID: "data-lake", Name: "Data Lake", Patterns: []string{"host:old-lake"}, Source: "import: cmdb.csv"},
	}}
	im := mustImport(t, "testdata/cmdb.csv", ImportOptions{})
	m, added, updated, removed := Merge(c, im.Systems, "import: cmdb.csv")
	if added != 2 || updated != 2 || removed != 1 {
		t.Fatalf("added %d updated %d removed %d", added, updated, removed)
	}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	// The hand-written HR System keeps what a person wrote (its place
	// host:old included) and gains the import's owner and places.
	hr := system(t, m.Systems, "hr-system")
	if hr.TargetDate != "2027-06-30" || hr.Notes != "board item" || hr.Owner != "Tom Becker" || !contains(hr.Patterns, "host:old") || !contains(hr.Patterns, "host:hr-db01") || hr.Source != "" {
		t.Fatalf("merged hr: %+v", hr)
	}
	if dl := system(t, m.Systems, "data-lake"); contains(dl.Patterns, "host:old-lake") {
		t.Fatalf("re-imported data lake kept a place gone from the export: %+v", dl)
	}
	system(t, m.Systems, "hand-made")
	for _, s := range m.Systems {
		if s.ID == "gone" {
			t.Fatal("system dropped from the newer export was kept")
		}
	}
}

// The A4 check: with a CMDB imported, findings from every kind of source
// get the right owner, and the gaps that remain are listed.
func TestOwnersAssignedAutomatically(t *testing.T) {
	cfg := &Config{}
	for _, f := range []string{"testdata/cmdb.csv", "testdata/servicenow.json"} {
		im := mustImport(t, f, ImportOptions{})
		cfg, _, _, _ = Merge(cfg, im.Systems, "import: "+f)
	}
	rsa := []algo.Info{algo.Classify("RSA-2048")}
	f := func(loc string) scan.Finding {
		return scan.Finding{Location: loc, Risk: algo.RiskCritical, QuantumVulnerable: true, Algorithms: rsa}
	}
	results := []*scan.Result{
		{Source: "tls://pay-api-01.corp.example.com:443", Findings: []scan.Finding{f("tls://pay-api-01.corp.example.com:443")}},
		{Source: "tls://10.0.1.12:8443", Findings: []scan.Finding{f("tls://10.0.1.12:8443")}},
		{Source: "s3://payments-archive/", Findings: []scan.Finding{f("s3://payments-archive/2019/a.gpg"), f("s3://payments-archive/2020/b.gpg")}},
		{Source: "postgres://scanner@hr-db01.corp.example.com:5432/hr", Findings: []scan.Finding{f("postgres://scanner@hr-db01.corp.example.com:5432/hr#employees.ssn")}},
		{Source: "s3://datalake-raw/", Findings: []scan.Finding{f("s3://datalake-raw/x.enc")}},
		// Local paths scanned by agents: owned through the agent's host.
		{Source: "/srv/backups", Host: "backup-01", Findings: []scan.Finding{f("/srv/backups/2018.tar.gpg"), f("/srv/backups/2019.tar.gpg")}},
		{Source: "/etc/ssl", Host: "mail.example.com", Findings: []scan.Finding{f("/etc/ssl/mail.key")}},
		{Source: "ssh://hr-web01", Findings: []scan.Finding{f("ssh://hr-web01:22")}},
		// Not in the CMDB.
		{Source: "/data", Host: "build-07", Findings: []scan.Finding{f("/data/sign.key")}},
	}
	p := Build(results, cfg.Systems, nil, time.Now())
	want := map[string]string{
		"tls://pay-api-01.corp.example.com:443":                             "Priya Shah",
		"tls://10.0.1.12:8443":                                              "Priya Shah",
		"s3://payments-archive/2019/a.gpg":                                  "Priya Shah",
		"postgres://scanner@hr-db01.corp.example.com:5432/hr#employees.ssn": "Tom Becker",
		"s3://datalake-raw/x.enc":                                           "Ana Ruiz",
		"/srv/backups/2018.tar.gpg":                                         "Lee Chen",
		"/etc/ssl/mail.key":                                                 "Sam Okafor",
		"ssh://hr-web01:22":                                                 "Tom Becker",
		"/data/sign.key":                                                    "",
	}
	for _, it := range p.Items {
		if w, ok := want[it.Finding.Location]; ok && it.Owner != w {
			t.Errorf("%s: owner %q, want %q", it.Finding.Location, it.Owner, w)
		}
	}
	// 10 of 11 at-risk findings have an owner.
	if p.Totals.AtRisk != 11 || p.Totals.Owned != 10 || p.Totals.OwnerCoverage != 90 || p.Totals.Unassigned != 1 {
		t.Fatalf("totals: %+v", p.Totals)
	}
	if len(p.Unowned) != 1 || p.Unowned[0].Where != "host:build-07" || p.Unowned[0].Example != "/data/sign.key" {
		t.Fatalf("gaps: %+v", p.Unowned)
	}
}

func TestHostPatterns(t *testing.T) {
	for _, c := range []struct {
		pattern, loc, host string
		want               bool
	}{
		{"host:db01", "tls://db01.corp.example.com:443", "", true},      // short name
		{"host:db01.corp.example.com", "ssh://admin@db01:22", "", true}, // FQDN in CMDB, short in scan
		{"host:db01", "tls://db011.corp:443", "", false},
		{"host:db01", "/var/lib/x", "DB01", true}, // local path on that agent
		{"host:db01", "/var/lib/x", "", false},
		{"host:db01", "s3://db01/x", "", false},
		{"host:*.corp.example.com", "tls://a.corp.example.com:443", "", true},
		{"host:fe80::1", "tls://[fe80::1]:443", "", true},
		{"bucket:logs", "s3://logs/2020/x", "", true},
		{"bucket:logs", "s3://logs-old/x", "", false},
		{"bucket:logs-*", "s3://logs-old/x", "", true},
		{"/srv", "/srv/data", "", true},
	} {
		if got, _ := matchesOn(c.pattern, c.loc, c.host); got != c.want {
			t.Errorf("%s vs %s (host %q): %v, want %v", c.pattern, c.loc, c.host, got, c.want)
		}
	}
	if err := (&Config{Systems: []System{{ID: "x", Name: "X", Patterns: []string{"host:"}}}}).Validate(); err == nil {
		t.Error("empty host: pattern accepted")
	}
}

func TestImportLeavesOutRetiredAndPicksOwnerSpelling(t *testing.T) {
	csv := "Application,Owner,Host name,Install status\n" +
		"Pay,priya shah,pay-01,Installed\n" +
		"Pay,Priya Shah,pay-02,Installed\n" +
		"Pay,Priya Shah,pay-03,In maintenance\n" +
		"Pay,Priya Shah,pay-old,Retired\n" +
		"Gone,Ann,gone-01,Decommissioned\n"
	im, err := Import([]byte(csv), ImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if im.Retired != 2 || len(im.Systems) != 1 {
		t.Fatalf("retired %d, systems %+v", im.Retired, im.Systems)
	}
	s := im.Systems[0]
	if s.Owner != "Priya Shah" || strings.Join(s.Patterns, " ") != "host:pay-01 host:pay-02 host:pay-03" {
		t.Fatalf("system: %+v", s)
	}
}

// TestAcmeCMDB runs a realistic dummy CMDB end to end: 156 servers of 25
// applications exported from ServiceNow (testdata/acme, made by make_cmdb.py)
// with the mess real ones have: retired servers, missing owners and
// applications, owner names in mixed case, machines listed by short, full or
// upper-case name; and an estate of the machines that exist, including three
// the CMDB does not know. Every finding must get exactly the owner the CMDB
// gives its machine, and nothing else.
func TestAcmeCMDB(t *testing.T) {
	b, err := os.ReadFile("testdata/acme/cmdb_ci_server.json")
	if err != nil {
		t.Fatal(err)
	}
	var cmdb struct {
		Result []struct {
			App struct {
				DisplayValue string `json:"display_value"`
			} `json:"u_application"`
			Owner struct {
				DisplayValue string `json:"display_value"`
			} `json:"owned_by"`
			Status string `json:"install_status"`
		} `json:"result"`
	}
	if err := json.Unmarshal(b, &cmdb); err != nil {
		t.Fatal(err)
	}
	// The answer key: each application's owner, as most live rows spell it.
	spellings := map[string]map[string]int{}
	retiredRows := 0
	for _, r := range cmdb.Result {
		if r.Status == "Retired" {
			retiredRows++
			continue
		}
		if r.App.DisplayValue != "" && r.Owner.DisplayValue != "" {
			if spellings[r.App.DisplayValue] == nil {
				spellings[r.App.DisplayValue] = map[string]int{}
			}
			spellings[r.App.DisplayValue][r.Owner.DisplayValue]++
		}
	}
	ownerOf := func(app string) string {
		best, n := "", 0
		for s, c := range spellings[app] {
			if c > n || (c == n && s < best) {
				best, n = s, c
			}
		}
		return best
	}
	var estate []struct {
		Host   string `json:"host"`
		App    string `json:"app"`
		HasApp bool   `json:"has_app"`
	}
	eb, _ := os.ReadFile("testdata/acme/estate.json")
	if err := json.Unmarshal(eb, &estate); err != nil {
		t.Fatal(err)
	}

	im, err := Import(b, ImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if im.Retired != retiredRows || len(im.Systems) != 25 {
		t.Fatalf("retired %d (want %d), systems %d", im.Retired, retiredRows, len(im.Systems))
	}
	cfg, _, _, _ := Merge(&Config{}, im.Systems, "import: servicenow")
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	rsa := []algo.Info{algo.Classify("RSA-2048")}
	want := map[string]string{}
	var results []*scan.Result
	for i, m := range estate {
		truth := ""
		if m.HasApp {
			truth = ownerOf(m.App)
		}
		// Files an agent on the machine found, and for some machines a TLS
		// service reached by the other form of its name.
		local := "/srv/" + m.Host + "/backup.gpg"
		r := &scan.Result{Source: "/srv", Host: m.Host, Findings: []scan.Finding{{Location: local, Risk: algo.RiskCritical, QuantumVulnerable: true, Algorithms: rsa}}}
		want[local] = truth
		if i%5 == 0 {
			name := m.Host
			if short, _, ok := strings.Cut(name, "."); ok {
				name = short
			} else {
				name += ".corp.acme.example"
			}
			loc := "tls://" + strings.ToUpper(name[:1]) + name[1:] + ":443"
			r.Findings = append(r.Findings, scan.Finding{Location: loc, Risk: algo.RiskCritical, QuantumVulnerable: true, Algorithms: rsa})
			want[loc] = truth
		}
		results = append(results, r)
	}
	p := Build(results, cfg.Systems, nil, time.Now())
	owned := 0
	for _, it := range p.Items {
		w, ok := want[it.Finding.Location]
		if !ok {
			t.Fatalf("unexpected finding %s", it.Finding.Location)
		}
		if it.Owner != w {
			t.Errorf("%s: owner %q, want %q", it.Finding.Location, it.Owner, w)
		}
		if w != "" {
			owned++
		}
	}
	if p.Totals.Owned != owned || p.Totals.AtRisk != len(want) {
		t.Fatalf("totals %+v, want owned %d of %d", p.Totals, owned, len(want))
	}
	// Shadow IT is reported as gaps, by name.
	gaps := map[string]bool{}
	for _, g := range p.Unowned {
		gaps[g.Where] = true
	}
	for _, h := range []string{"host:jenkins-old.corp.acme.example", "host:test-vm-42", "host:marketing-share.corp.acme.example"} {
		if !gaps[h] {
			t.Errorf("gap %s not reported: %v", h, gaps)
		}
	}
	t.Logf("%d of %d findings at risk owned (%d%%); %d gaps", p.Totals.Owned, p.Totals.AtRisk, p.Totals.OwnerCoverage, len(p.Unowned))
}

// B8: a Platform column marks the team that owns shared places, and a
// re-import that lacks the column keeps a platform owner marked by hand.
func TestImportPlatform(t *testing.T) {
	csv := "Application,Owner,Host name,Platform\nStorage,Sam,files-01,yes\nBilling,Ann,files-01,no\n"
	im, err := Import([]byte(csv), ImportOptions{Source: "cmdb"})
	if err != nil {
		t.Fatal(err)
	}
	if !system(t, im.Systems, "storage").Platform || system(t, im.Systems, "billing").Platform {
		t.Fatalf("platform: %+v", im.Systems)
	}
	if im.Columns["platform"] != "Platform" {
		t.Fatalf("columns: %v", im.Columns)
	}
	again, err := Import([]byte("Application,Owner,Host name\nStorage,Sam,files-01\n"), ImportOptions{Source: "cmdb"})
	if err != nil {
		t.Fatal(err)
	}
	merged, _, _, _ := Merge(&Config{Systems: im.Systems}, again.Systems, "import: cmdb")
	if !system(t, merged.Systems, "storage").Platform {
		t.Fatalf("re-import dropped the platform mark: %+v", merged.Systems)
	}
}

func TestImportBusinessUnit(t *testing.T) {
	csv := "Application,Owner,Business Unit,Host\nPayroll,pat@example.com,Finance,pay01\nWebsite,web@example.com,,web01\n"
	im, err := Import([]byte(csv), ImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	units := map[string]string{}
	for _, s := range im.Systems {
		units[s.Name] = s.BusinessUnit
	}
	if units["Payroll"] != "Finance" || units["Website"] != "" {
		t.Fatalf("business units: %v (columns %v)", units, im.Columns)
	}
	// A unit set by hand survives an import without one.
	c := &Config{Systems: []System{{ID: im.Systems[1].ID, Name: "Website", BusinessUnit: "Marketing", Patterns: []string{"host:web01"}}}}
	m, _, _, _ := Merge(c, im.Systems, "import: cmdb.csv")
	for _, s := range m.Systems {
		if s.Name == "Website" && s.BusinessUnit != "Marketing" {
			t.Errorf("hand-set unit lost: %q", s.BusinessUnit)
		}
	}
}
