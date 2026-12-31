package ee

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/ee/access"
	"github.com/miteshpant/rewrap/ee/scim"
	"github.com/miteshpant/rewrap/ee/users"
	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/plan"
	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/server"
	"github.com/miteshpant/rewrap/server/api"
	"github.com/miteshpant/rewrap/server/servertest"
)

// scopeEnv is a server with three applications, findings in each and in
// none, two agents, and people with different access.
type scopeEnv struct {
	t     *testing.T
	s     *server.Server
	hs    *httptest.Server
	users *users.Users
	agent api.AgentCreated // sources /data, /data/payroll, /data/web
	web   api.AgentCreated // source /data/web only
}

func newScopeEnv(t *testing.T, cfg Config) *scopeEnv {
	t.Helper()
	db, key := servertest.DB(t)
	s, err := server.New(server.Config{DBPath: db, AuditKeyFile: key, AdminToken: admin})
	if err != nil {
		t.Fatal(err)
	}
	exts, err := Extensions(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Use(exts...); err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(func() { hs.Close(); s.Close() })
	e := &scopeEnv{t: t, s: s, hs: hs}
	for _, x := range exts {
		if u, ok := x.(*users.Users); ok {
			e.users = u
		}
	}
	cfgJSON := plan.Config{Systems: []plan.System{
		{ID: "payroll", Name: "Payroll", Owner: "pat@example.com", BusinessUnit: "Finance", Patterns: []string{"/data/payroll/"}},
		{ID: "ledger", Name: "Ledger", BusinessUnit: "Finance", Patterns: []string{"/data/ledger/"}},
		{ID: "web", Name: "Website", BusinessUnit: "Marketing", Patterns: []string{"/data/web/"}},
	}}
	e.call("PUT", "/api/v1/ee/plan/config", admin, cfgJSON, nil, 200)
	e.call("POST", "/api/v1/agents", admin, map[string]string{"name": "edge"}, &e.agent, 201)
	e.call("POST", "/api/v1/agent/heartbeat", e.agent.Token, api.Heartbeat{Hostname: "edge", Sources: []string{"/data", "/data/payroll", "/data/web"}, CanMigrate: true}, nil, 200)
	e.call("POST", "/api/v1/agents", admin, map[string]string{"name": "webhost"}, &e.web, 201)
	e.call("POST", "/api/v1/agent/heartbeat", e.web.Token, api.Heartbeat{Hostname: "webhost", Sources: []string{"/data/web"}, CanMigrate: true}, nil, 200)
	f := func(loc string, r algo.Risk) scan.Finding {
		return scan.Finding{Location: loc, Format: "OpenPGP message", Risk: r, QuantumVulnerable: true, Algorithms: []algo.Info{algo.Classify("RSA")}}
	}
	e.call("POST", "/api/v1/scans/import", admin, &scan.Result{Tool: "rewrap", Source: "/data", Findings: []scan.Finding{
		f("/data/payroll/2019.gpg", algo.RiskCritical),
		f("/data/ledger/q1.gpg", algo.RiskHigh),
		f("/data/web/site.gpg", algo.RiskHigh),
		f("/data/other/x.gpg", algo.RiskMedium),
	}}, nil, 201)
	return e
}

func (e *scopeEnv) call(method, path, token string, body, out any, want int) string {
	e.t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = strings.NewReader(string(b))
	}
	req, _ := http.NewRequest(method, e.hs.URL+path, r)
	switch {
	case strings.HasPrefix(token, "cookie:"):
		req.AddCookie(&http.Cookie{Name: users.CookieName, Value: strings.TrimPrefix(token, "cookie:")})
		req.Header.Set(users.CSRFHeader, "1")
	case token != "":
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if want != 0 && resp.StatusCode != want {
		e.t.Fatalf("%s %s: %d %s, want %d", method, path, resp.StatusCode, b, want)
	}
	if out != nil {
		json.Unmarshal(b, out)
	}
	return string(b)
}

// person signs in someone with the given access and returns their session.
func (e *scopeEnv) person(email, role string, sc *api.Scope) string {
	e.t.Helper()
	u, err := e.users.UpsertAccess("test|"+email, email, email, role, sc)
	if err != nil {
		e.t.Fatal(err)
	}
	sid, err := e.users.NewSession(u.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	return "cookie:" + sid
}

func locations(fs []scan.Finding) string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Location)
	}
	return strings.Join(out, ",")
}

// Every view a scoped person can open shows their applications only, and
// everything else is refused.
func TestScopedAccess(t *testing.T) {
	e := newScopeEnv(t, Config{})
	pat := e.person("pat@example.com", "operator", &api.Scope{Systems: []string{"payroll"}})

	var ov api.Overview
	e.call("GET", "/api/v1/overview", pat, nil, &ov, 200)
	if ov.Findings != 1 || ov.Sources != 1 || ov.ByRisk["critical"] != 1 || ov.ByRisk["high"] != 0 {
		t.Errorf("overview: %d findings in %d sources, by risk %v", ov.Findings, ov.Sources, ov.ByRisk)
	}
	var inv []scan.Finding
	e.call("GET", "/api/v1/inventory", pat, nil, &inv, 200)
	if locations(inv) != "/data/payroll/2019.gpg" {
		t.Errorf("inventory: %s", locations(inv))
	}
	var scans []api.ScanSummary
	e.call("GET", "/api/v1/scans", pat, nil, &scans, 200)
	if len(scans) != 1 || scans[0].Findings != 1 {
		t.Fatalf("scans: %+v", scans)
	}
	var res scan.Result
	e.call("GET", "/api/v1/scans/"+scans[0].ID, pat, nil, &res, 200)
	if locations(res.Findings) != "/data/payroll/2019.gpg" || res.Summary.Findings != 1 {
		t.Errorf("scan: %s (%d)", locations(res.Findings), res.Summary.Findings)
	}
	if csv := e.call("GET", "/api/v1/scans/"+scans[0].ID+"/report?format=csv", pat, nil, nil, 200); strings.Contains(csv, "/data/web/") || strings.Contains(csv, "/data/other/") {
		t.Errorf("report shows another application's findings:\n%s", csv)
	}

	var pl plan.Plan
	e.call("GET", "/api/v1/ee/plan", pat, nil, &pl, 200)
	if len(pl.Systems) != 1 || pl.Systems[0].System.ID != "payroll" || pl.Totals.Findings != 1 || len(pl.Trend) != 0 || len(pl.Unowned) != 0 {
		t.Errorf("plan: %d systems, %d findings, %d trend points, %d unowned", len(pl.Systems), pl.Totals.Findings, len(pl.Trend), len(pl.Unowned))
	}
	e.call("GET", "/api/v1/ee/plan?format=federal", pat, nil, nil, 403)
	if csv := e.call("GET", "/api/v1/ee/plan?format=csv", pat, nil, nil, 200); strings.Contains(csv, "/data/web/") || !strings.Contains(csv, "/data/payroll/") {
		t.Errorf("plan CSV:\n%s", csv)
	}
	var cfg plan.Config
	e.call("GET", "/api/v1/ee/plan/config", pat, nil, &cfg, 200)
	if len(cfg.Systems) != 1 || cfg.Systems[0].ID != "payroll" {
		t.Errorf("plan config: %+v", cfg.Systems)
	}
	var tr struct {
		Points []struct {
			AtRisk  int `json:"at_risk"`
			Sources int `json:"sources"`
		} `json:"points"`
		Systems []struct{ ID string } `json:"systems"`
	}
	e.call("GET", "/api/v1/ee/trends", pat, nil, &tr, 200)
	if len(tr.Systems) != 1 || tr.Systems[0].ID != "payroll" || len(tr.Points) == 0 || tr.Points[len(tr.Points)-1].AtRisk != 1 {
		t.Errorf("trends: %+v", tr)
	}
	var rep struct{ Findings, Sources int }
	e.call("GET", "/api/v1/ee/compliance/nist-pqc", pat, nil, &rep, 200)
	if rep.Findings != 1 || rep.Sources != 1 {
		t.Errorf("compliance: %+v", rep)
	}

	// Agents and jobs reaching into the scope only.
	var agents []api.Agent
	e.call("GET", "/api/v1/agents", pat, nil, &agents, 200)
	if len(agents) != 1 || agents[0].ID != e.agent.ID {
		t.Errorf("agents: %+v", agents)
	}
	e.call("POST", "/api/v1/jobs", pat, api.JobRequest{Kind: api.JobScan, AgentID: e.agent.ID, Location: "/data"}, nil, 201) // reads payroll too
	e.call("POST", "/api/v1/jobs", pat, api.JobRequest{Kind: api.JobMigrate, AgentID: e.agent.ID, Location: "/data"}, nil, 403)
	e.call("POST", "/api/v1/jobs", pat, api.JobRequest{Kind: api.JobMigrate, AgentID: e.agent.ID, Location: "/data/payroll"}, nil, 201)
	e.call("POST", "/api/v1/jobs", pat, api.JobRequest{Kind: api.JobScan, AgentID: e.web.ID, Location: "/data/web"}, nil, 403)
	var other api.Job
	e.call("POST", "/api/v1/jobs", admin, api.JobRequest{Kind: api.JobScan, AgentID: e.web.ID, Location: "/data/web"}, &other, 201)
	var jobs []api.Job
	e.call("GET", "/api/v1/jobs", pat, nil, &jobs, 200)
	if len(jobs) != 2 {
		t.Errorf("jobs: %d, want their 2", len(jobs))
	}
	e.call("POST", "/api/v1/jobs/"+other.ID+"/cancel", pat, nil, nil, 404)

	// Routes that cover the whole organization refuse a scoped person.
	for _, r := range []struct{ method, path string }{
		{"GET", "/api/v1/ee/cbom"},
		{"GET", "/api/v1/ee/tickets"},
		{"POST", "/api/v1/scans/import"},
		{"GET", "/api/v1/audit"},
		{"GET", "/api/v1/ee/users"},
		{"PUT", "/api/v1/ee/plan/config"},
	} {
		if code := e.code(r.method, r.path, pat); code != 403 {
			t.Errorf("%s %s: %d, want 403", r.method, r.path, code)
		}
	}
	// Their own API tokens work, with the same scope.
	var tok users.TokenCreated
	e.call("POST", "/api/v1/ee/tokens", pat, map[string]any{"name": "ci", "role": "viewer"}, &tok, 201)
	e.call("GET", "/api/v1/inventory", tok.Secret, nil, &inv, 200)
	if locations(inv) != "/data/payroll/2019.gpg" {
		t.Errorf("token inventory: %s", locations(inv))
	}
}

func (e *scopeEnv) code(method, path, token string) int {
	req, _ := http.NewRequest(method, e.hs.URL+path, strings.NewReader("{}"))
	req.AddCookie(&http.Cookie{Name: users.CookieName, Value: strings.TrimPrefix(token, "cookie:")})
	req.Header.Set(users.CSRFHeader, "1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestScopeByBusinessUnitAndLimits(t *testing.T) {
	e := newScopeEnv(t, Config{})
	fin := e.person("fin@example.com", "viewer", &api.Scope{BusinessUnits: []string{"Finance"}})
	var inv []scan.Finding
	e.call("GET", "/api/v1/inventory", fin, nil, &inv, 200)
	if locations(inv) != "/data/payroll/2019.gpg,/data/ledger/q1.gpg" {
		t.Errorf("business unit inventory: %s", locations(inv))
	}
	e.call("POST", "/api/v1/jobs", fin, api.JobRequest{Kind: api.JobScan, AgentID: e.agent.ID, Location: "/data"}, nil, 403) // viewer

	nobody := e.person("x@example.com", "viewer", &api.Scope{Systems: []string{"no-such-app"}})
	var ov api.Overview
	e.call("GET", "/api/v1/overview", nobody, nil, &ov, 200)
	e.call("GET", "/api/v1/inventory", nobody, nil, &inv, 200)
	if ov.Findings != 0 || len(inv) != 0 {
		t.Errorf("an empty scope sees %d findings, %d in the inventory", ov.Findings, len(inv))
	}

	// A scoped admin cannot be made, and a stored one acts as an operator.
	if _, err := e.users.UpsertAccess("test|boss", "boss@example.com", "boss", "admin", &api.Scope{Systems: []string{"web"}}); err == nil {
		t.Error("a scoped admin was created")
	}
	var users_ []users.User
	e.call("GET", "/api/v1/ee/users", admin, nil, &users_, 200)
	var finID string
	for _, u := range users_ {
		if u.Email == "fin@example.com" {
			finID = u.ID
		}
	}
	e.call("PATCH", "/api/v1/ee/users/"+finID, admin, map[string]any{"role": "admin"}, nil, 400)
	e.call("PATCH", "/api/v1/ee/users/"+finID, admin, map[string]any{"role": "operator", "scope": map[string]any{"systems": []string{"web"}}}, nil, 200)
	e.call("GET", "/api/v1/inventory", fin, nil, &inv, 200)
	if locations(inv) != "/data/web/site.gpg" {
		t.Errorf("after an admin's change: %s", locations(inv))
	}
	e.call("PATCH", "/api/v1/ee/users/"+finID, admin, map[string]any{"scope": nil}, nil, 200)
	e.call("GET", "/api/v1/inventory", fin, nil, &inv, 200)
	if len(inv) != 4 {
		t.Errorf("organization-wide again: %d findings", len(inv))
	}
	e.s.DB().Exec(`UPDATE ee_users SET role = 'admin', scope = '{"systems":["web"]}' WHERE id = ?`, finID)
	var me api.Principal
	e.call("GET", "/api/v1/me", fin, nil, &me, 200)
	if me.Role != "operator" || me.Scope == nil {
		t.Errorf("a stored scoped admin: %+v", me)
	}
}

// SCIM, as Okta and Microsoft Entra ID send it.
func TestSCIMProvisioning(t *testing.T) {
	t.Setenv("TEST_SCIM_TOKEN", strings.Repeat("s", 40))
	e := newScopeEnv(t, Config{
		SCIM: &scim.Config{TokenEnv: "TEST_SCIM_TOKEN"},
		Access: []access.Grant{
			{Group: "rewrap-admins", Role: "admin"},
			{Group: "payroll-eng", Role: "operator", Systems: []string{"payroll"}},
		},
	})
	scimTok := strings.Repeat("s", 40)
	sc := func(method, path string, body any, out any, want int) string {
		return e.call(method, "/scim/v2"+path, scimTok, body, out, want)
	}
	e.call("GET", "/scim/v2/Users", "wrong", nil, nil, 401)
	sc("GET", "/ServiceProviderConfig", nil, nil, 200)

	var alice struct {
		ID     string `json:"id"`
		Active bool   `json:"active"`
	}
	sc("POST", "/Users", map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:User"}, "userName": "alice@example.com",
		"name": map[string]string{"givenName": "Alice", "familyName": "Ng"}, "emails": []map[string]any{{"value": "alice@example.com", "primary": true}}, "active": true}, &alice, 201)
	sc("POST", "/Users", map[string]any{"userName": "ALICE@example.com"}, nil, 409)
	var found struct{ TotalResults int }
	sc("GET", `/Users?filter=userName+eq+%22Alice@Example.com%22`, nil, &found, 200)
	if found.TotalResults != 1 {
		t.Errorf("filter by userName: %d", found.TotalResults)
	}
	account := func() users.User {
		var us []users.User
		e.call("GET", "/api/v1/ee/users", admin, nil, &us, 200)
		for _, u := range us {
			if u.Email == "alice@example.com" {
				return u
			}
		}
		t.Fatal("no account for alice")
		return users.User{}
	}
	if a := account(); !a.Disabled || a.ManagedBy != "scim" {
		t.Errorf("before any group: disabled=%v managed_by=%q", a.Disabled, a.ManagedBy)
	}

	var group struct{ ID string }
	sc("POST", "/Groups", map[string]any{"displayName": "payroll-eng", "members": []map[string]string{{"value": alice.ID}}}, &group, 201)
	if a := account(); a.Disabled || a.Role != "operator" || a.Scope == nil || a.Scope.Systems[0] != "payroll" {
		t.Errorf("in payroll-eng: %+v", a)
	}
	// First sign-in with single sign-on links to the provisioned account
	// and keeps the access SCIM gave.
	u, err := e.users.UpsertAccess("https://idp.example|alice", "alice@example.com", "Alice Ng", "viewer", nil)
	if err != nil || u.ID != account().ID || u.Role != "operator" || u.Scope == nil {
		t.Errorf("SSO link: %+v %v", u, err)
	}
	sid, _ := e.users.NewSession(u.ID)
	var inv []scan.Finding
	e.call("GET", "/api/v1/inventory", "cookie:"+sid, nil, &inv, 200)
	if locations(inv) != "/data/payroll/2019.gpg" {
		t.Errorf("alice's inventory: %s", locations(inv))
	}
	// An admin cannot override SCIM-managed access.
	e.call("PATCH", "/api/v1/ee/users/"+u.ID, admin, map[string]any{"role": "admin"}, nil, 409)

	// Entra deactivates with a string; access and the session end at once.
	sc("PATCH", "/Users/"+alice.ID, map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{{"op": "Replace", "path": "active", "value": "False"}}}, nil, 200)
	if !account().Disabled {
		t.Error("deactivated but not disabled")
	}
	e.call("GET", "/api/v1/inventory", "cookie:"+sid, nil, nil, 401)
	// Okta reactivates with an object.
	sc("PATCH", "/Users/"+alice.ID, map[string]any{"Operations": []map[string]any{{"op": "replace", "value": map[string]any{"active": true}}}}, nil, 200)
	if account().Disabled {
		t.Error("reactivated but still disabled")
	}
	// Removed from the group: no access.
	sc("PATCH", "/Groups/"+group.ID, map[string]any{"Operations": []map[string]any{{"op": "remove", "path": `members[value eq "` + alice.ID + `"]`}}}, nil, 200)
	if !account().Disabled {
		t.Error("removed from every group but still enabled")
	}
	// An organization-wide group wins over a scoped one.
	var admins struct{ ID string }
	sc("POST", "/Groups", map[string]any{"displayName": "rewrap-admins"}, &admins, 201)
	sc("PATCH", "/Groups/"+admins.ID, map[string]any{"Operations": []map[string]any{{"op": "add", "path": "members", "value": []map[string]string{{"value": alice.ID}}}}}, nil, 200)
	if a := account(); a.Disabled || a.Role != "admin" || a.Scope != nil {
		t.Errorf("in rewrap-admins: %+v", a)
	}
	// Deleted: disabled, gone from SCIM, still named in the audit log.
	sc("DELETE", "/Users/"+alice.ID, nil, nil, 204)
	sc("GET", "/Users/"+alice.ID, nil, nil, 404)
	if !account().Disabled {
		t.Error("deleted but still enabled")
	}
	var log []api.AuditEntry
	e.call("GET", "/api/v1/audit", admin, nil, &log, 200)
	n := 0
	for _, a := range log {
		if a.Actor == "SCIM" {
			n++
		}
	}
	if n < 5 {
		t.Errorf("%d SCIM changes in the audit log", n)
	}
}

// Pre-audit findings on scoped access: other spellings of a location are
// refused, agents show only the person's sources, setup shows no
// organization totals, and a broad job can't be cancelled by a scoped
// person who didn't start it.
func TestScopedAccessHardening(t *testing.T) {
	e := newScopeEnv(t, Config{})
	pat := e.person("pat@example.com", "operator", &api.Scope{Systems: []string{"payroll"}})

	for _, loc := range []string{"/data/./payroll", "/data//payroll", "/data/payroll/../web", "/data/payroll/.", "/data/web/.."} {
		e.call("POST", "/api/v1/jobs", pat, api.JobRequest{Kind: api.JobMigrate, AgentID: e.agent.ID, Location: loc}, nil, 400)
		e.call("POST", "/api/v1/jobs", admin, api.JobRequest{Kind: api.JobScan, AgentID: e.agent.ID, Location: loc}, nil, 400)
	}
	// The source list is not leaked in errors to a scoped person.
	if b := e.call("POST", "/api/v1/jobs", pat, api.JobRequest{Kind: api.JobScan, AgentID: e.agent.ID, Location: "/elsewhere"}, nil, 400); strings.Contains(b, "/data/web") {
		t.Errorf("error lists other sources: %s", b)
	}

	var agents []api.Agent
	e.call("GET", "/api/v1/agents", pat, nil, &agents, 200)
	if len(agents) != 1 || strings.Join(agents[0].Sources, ",") != "/data,/data/payroll" {
		t.Errorf("agents seen: %+v", agents)
	}

	var st api.Setup
	e.call("GET", "/api/v1/setup", pat, nil, &st, 200)
	if st.Agents != 1 || st.Scans != 1 {
		t.Errorf("setup shows %d agents and %d scans, want the person's 1 and 1", st.Agents, st.Scans)
	}

	// A broad scan started by an administrator: pat sees it, without its
	// counts, and may not cancel it.
	var broad api.Job
	e.call("POST", "/api/v1/jobs", admin, api.JobRequest{Kind: api.JobScan, AgentID: e.agent.ID, Location: "/data"}, &broad, 201)
	e.call("POST", "/api/v1/jobs/"+broad.ID+"/cancel", pat, nil, nil, 403)
	// Pat's own job on payroll they may cancel.
	var own api.Job
	e.call("POST", "/api/v1/jobs", pat, api.JobRequest{Kind: api.JobScan, AgentID: e.agent.ID, Location: "/data/payroll"}, &own, 201)
	e.call("POST", "/api/v1/jobs/"+own.ID+"/cancel", pat, nil, nil, 200)
}

// An account someone already has from single sign-on is taken over when
// SCIM provisions their email, so SCIM's deprovisioning reaches it, and a
// sign-in whose claims map to no role does not disable a SCIM account.
func TestSCIMAdoptsExistingAccount(t *testing.T) {
	t.Setenv("TEST_SCIM_TOKEN", strings.Repeat("s", 40))
	e := newScopeEnv(t, Config{
		SCIM:   &scim.Config{TokenEnv: "TEST_SCIM_TOKEN"},
		Access: []access.Grant{{Group: "payroll-eng", Role: "operator", Systems: []string{"payroll"}}},
	})
	scimTok := strings.Repeat("s", 40)
	before, err := e.users.Upsert("idp|bob", "bob@example.com", "Bob", "admin")
	if err != nil {
		t.Fatal(err)
	}
	var bob struct{ ID string }
	e.call("POST", "/scim/v2/Users", scimTok, map[string]any{"userName": "bob@example.com", "emails": []map[string]any{{"value": "bob@example.com"}}}, &bob, 201)
	e.call("POST", "/scim/v2/Users", scimTok, map[string]any{"userName": "bob2", "emails": []map[string]any{{"value": "BOB@example.com"}}}, nil, 409)
	var us []users.User
	e.call("GET", "/api/v1/ee/users", admin, nil, &us, 200)
	n := 0
	for _, u := range us {
		if strings.EqualFold(u.Email, "bob@example.com") {
			n++
			if u.ID != before.ID || u.ManagedBy != "scim" || !u.Disabled {
				t.Errorf("adopted account: %+v", u)
			}
		}
	}
	if n != 1 {
		t.Fatalf("%d accounts for bob", n)
	}
	if !e.users.Managed("idp|bob", "bob@example.com") {
		t.Fatal("adopted account not reported as managed")
	}
	if found, _ := e.users.Deprovision("idp|bob", "no role mapping at sign-in"); found {
		t.Fatal("a sign-in deprovisioned a SCIM account")
	}
}

// Phase H6: a person limited to some applications sees only their
// services on the Traffic page, with totals from those, and no client
// networks or days (which span services).
func TestScopedTraffic(t *testing.T) {
	e := newScopeEnv(t, Config{})
	e.call("PUT", "/api/v1/ee/plan/config", admin, plan.Config{Systems: []plan.System{
		{ID: "web", Name: "Website", BusinessUnit: "Marketing", Patterns: []string{"/data/web/", "tls://www.example.com"}},
		{ID: "payroll", Name: "Payroll", BusinessUnit: "Finance", Patterns: []string{"tls://pay.example.com"}},
	}}, nil, 200)
	c := func(pq, classical int) scan.CoverageCounts {
		return scan.CoverageCounts{Connections: pq + classical, PQ: pq, Classical: classical}
	}
	e.call("POST", "/api/v1/scans/import", admin, &scan.Result{Tool: "rewrap", Source: "/var/log/zeek", TrafficCoverage: &scan.TrafficCoverage{
		Total: c(5, 5),
		Services: []scan.ServiceCoverage{
			{Location: "tls://www.example.com:443", CoverageCounts: c(4, 1)},
			{Location: "tls://pay.example.com:443", CoverageCounts: c(1, 4)},
		},
		Clients:      []scan.ClientCoverage{{Group: "10.0.0.0/24", CoverageCounts: c(5, 4)}, {Group: "10.9.0.0/24", CoverageCounts: c(0, 1)}},
		Days:         []scan.DayCoverage{{Date: "2026-12-30", CoverageCounts: c(5, 5)}},
		SuspectPaths: []scan.SuspectPath{{Client: "10.9.0.0/24", Service: "tls://pay.example.com:443", Confidence: "high", CoverageCounts: scan.CoverageCounts{Failed: 1}, Check: "rewrap pqcheck tls://pay.example.com:443"}},
	}}, nil, 201)
	sam := e.person("sam@example.com", "viewer", &api.Scope{Systems: []string{"web"}})
	var all, mine api.Traffic
	e.call("GET", "/api/v1/traffic", admin, nil, &all, 200)
	e.call("GET", "/api/v1/traffic", sam, nil, &mine, 200)
	if len(all.Coverage.Services) != 2 || all.Coverage.Total.Connections != 10 || len(all.Coverage.SuspectPaths) != 1 {
		t.Fatalf("admin: %+v", all.Coverage)
	}
	// By application: the admin sees both, the scoped person only theirs;
	// the board report has the traffic section.
	var apps, myApps plan.TrafficSummary
	e.call("GET", "/api/v1/ee/traffic/applications", admin, nil, &apps, 200)
	e.call("GET", "/api/v1/ee/traffic/applications", sam, nil, &myApps, 200)
	if len(apps.Applications) != 2 || apps.Applications[0].System != "payroll" || apps.Applications[0].SuspectPaths != 1 {
		t.Fatalf("applications: %+v", apps.Applications)
	}
	if len(myApps.Applications) != 1 || myApps.Applications[0].System != "web" {
		t.Fatalf("scoped applications: %+v", myApps.Applications)
	}
	if board := e.call("GET", "/api/v1/ee/plan?format=html", admin, nil, nil, 200); !strings.Contains(board, "Real traffic") || !strings.Contains(board, "50%</b> of connections") {
		t.Error("board report lacks the traffic section")
	}
	if !mine.Scoped || len(mine.Coverage.Services) != 1 || mine.Coverage.Services[0].Location != "tls://www.example.com:443" ||
		mine.Coverage.Total != c(4, 1) || len(mine.Coverage.Clients) != 0 || len(mine.Coverage.Days) != 0 || len(mine.Coverage.SuspectPaths) != 0 {
		t.Fatalf("scoped: %+v", mine.Coverage)
	}

	// Review HR-13: a source reporting only payroll, with earlier dates,
	// is neither counted nor dated for sam.
	day := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	e.call("POST", "/api/v1/scans/import", admin, &scan.Result{Tool: "rewrap", Source: "/var/log/payroll", TrafficCoverage: &scan.TrafficCoverage{
		From: day, To: day.Add(time.Hour), Total: c(0, 3),
		Services: []scan.ServiceCoverage{{Location: "tls://pay.example.com:443", CoverageCounts: c(0, 3)}},
	}}, nil, 201)
	e.call("GET", "/api/v1/traffic", admin, nil, &all, 200)
	e.call("GET", "/api/v1/traffic", sam, nil, &mine, 200)
	if all.Sources != 2 || mine.Sources != 1 || !mine.Coverage.From.IsZero() || len(mine.Reports) != 1 {
		t.Fatalf("scoped sources: admin %d, sam %d from %v reports %+v", all.Sources, mine.Sources, mine.Coverage.From, mine.Reports)
	}
}
