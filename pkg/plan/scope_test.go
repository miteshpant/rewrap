package plan

import "testing"

func scopeSystems() []System {
	return []System{
		{ID: "payroll", Name: "Payroll", BusinessUnit: "Finance", Patterns: []string{"s3://backups/payroll/", "/srv/payroll/"}},
		{ID: "ledger", Name: "Ledger", BusinessUnit: "Finance", Patterns: []string{"/srv/payroll/ledger/"}},
		{ID: "web", Name: "Website", BusinessUnit: "Marketing", Patterns: []string{"tls://www.example.com*", "host:web01"}},
		{ID: "logs", Name: "Logs", Patterns: []string{"/srv/*/logs/"}},
		{ID: "shared-a", Name: "A", Patterns: []string{"/srv/common/"}},
		{ID: "shared-b", Name: "B", Patterns: []string{"/srv/common/"}},
	}
}

func TestScopeBySystemAndUnit(t *testing.T) {
	ss := scopeSystems()
	byID := NewScopeMatcher([]string{"payroll"}, nil, ss)
	byUnit := NewScopeMatcher(nil, []string{"finance"}, ss) // case does not matter
	none := NewScopeMatcher([]string{"nope"}, []string{"Nope"}, ss)
	if byID.Key() != "payroll" || byUnit.Key() != "ledger,payroll" || none.Key() != "" {
		t.Fatalf("keys: %q %q %q", byID.Key(), byUnit.Key(), none.Key())
	}
	cases := []struct {
		loc, host            string
		id, unit, nothingSee bool
	}{
		{"s3://backups/payroll/2019/a.gpg", "", true, true, false},
		{"/srv/payroll/ledger/x.key", "", false, true, false}, // ledger is more specific
		{"tls://www.example.com:443", "", false, false, false},
		{"/var/www/site.key", "web01", false, false, false}, // claimed by host:web01
		{"/srv/other/x", "", false, false, false},           // unowned: no scoped person sees it
	}
	for _, c := range cases {
		if got := byID.Finding(c.loc, c.host); got != c.id {
			t.Errorf("by id, %s: %v", c.loc, got)
		}
		if got := byUnit.Finding(c.loc, c.host); got != c.unit {
			t.Errorf("by unit, %s: %v", c.loc, got)
		}
		if none.Finding(c.loc, c.host) {
			t.Errorf("empty scope sees %s", c.loc)
		}
	}
	// A place shared equally: both systems' people see it.
	a := NewScopeMatcher([]string{"shared-b"}, nil, ss)
	if !a.Finding("/srv/common/k.pem", "") {
		t.Error("a shared place is hidden from one of its systems")
	}
}

func TestScopeReaches(t *testing.T) {
	ss := scopeSystems()
	m := NewScopeMatcher([]string{"payroll", "web"}, nil, ss)
	for loc, want := range map[string]bool{
		"/srv":                      true, // payroll lies under it
		"/srv/payroll":              true,
		"/srv/other":                false,
		"s3://backups":              true,
		"tls://www.example.com:443": true,
		"/home":                     false,
	} {
		if got := m.Reaches(loc, ""); got != want {
			t.Errorf("Reaches(%s) = %v", loc, got)
		}
	}
	if !m.Reaches("/anything", "web01") {
		t.Error("a local path on an in-scope host")
	}
}

// A person may change only places wholly theirs.
func TestScopeCovers(t *testing.T) {
	ss := scopeSystems()
	payroll := NewScopeMatcher([]string{"payroll"}, nil, ss)
	finance := NewScopeMatcher(nil, []string{"Finance"}, ss)
	for _, c := range []struct {
		m    *ScopeMatcher
		loc  string
		want bool
		why  string
	}{
		{payroll, "s3://backups/payroll/2019", true, "wholly payroll"},
		{payroll, "/srv/payroll", false, "ledger, another system, lies inside"},
		{finance, "/srv/payroll", false, "a logs glob may claim folders inside"},
		{finance, "/srv/payroll/ledger", false, "the logs glob still may"},
		{payroll, "/srv", false, "not payroll's"},
		{NewScopeMatcher([]string{"shared-a"}, nil, ss), "/srv/common", false, "shared with a system outside the scope"},
		{NewScopeMatcher([]string{"shared-a", "shared-b", "logs"}, nil, ss), "/srv/common", true, "every claimant in scope"},
	} {
		if got := c.m.Covers(c.loc, ""); got != c.want {
			t.Errorf("Covers(%s) = %v: %s", c.loc, got, c.why)
		}
	}
}

// QA SRV-1: a pattern written without its trailing slash claims the folder
// and what is under it, never a sibling that only shares its name's start.
func TestBarePrefixStopsAtSeparator(t *testing.T) {
	ss := []System{
		{ID: "payroll", Patterns: []string{"/srv/payroll", "tls://pay.example.com", `C:\data\payroll`}},
		{ID: "hr", Patterns: []string{"/srv/hr/"}},
	}
	m := NewScopeMatcher([]string{"payroll"}, nil, ss)
	for loc, want := range map[string]bool{
		"/srv/payroll":                          true,
		"/srv/payroll/keys.pem":                 true,
		"/srv/payroll/a.zip!inner/key.pem":      true,
		"/srv/payroll-archive-restricted/s.pem": false,
		"/srv/payrollX":                         false,
		"tls://pay.example.com:443":             true,
		"tls://pay.example.community:443":       false,
		`C:\data\payroll\k.pfx`:                 true,
		`C:\data\payroll2\k.pfx`:                false,
	} {
		if got := m.Finding(loc, ""); got != want {
			t.Errorf("Finding(%q) = %v, want %v", loc, got, want)
		}
	}
	for loc, want := range map[string]bool{
		"/srv":                 true, // payroll is under it
		"/srv/":                true,
		"/srv/pay":             false, // beside it, not above it
		"/srv/payroll-archive": false,
		"/srv/payroll/sub":     true,
	} {
		if got := m.Reaches(loc, ""); got != want {
			t.Errorf("Reaches(%q) = %v, want %v", loc, got, want)
		}
	}
	if m.Covers("/srv/payroll-archive-restricted", "") {
		t.Error("Covers a sibling of the scoped folder")
	}
	if !m.Covers("/srv/payroll", "") {
		t.Error("does not cover its own folder")
	}
}
