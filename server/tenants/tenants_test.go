package tenants

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/server"
	"github.com/miteshpant/rewrap/server/api"
)

func twoTenants(t *testing.T) (*Router, *httptest.Server) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("ACME_ADMIN", "acme-admin-token")
	t.Setenv("GLOBEX_ADMIN", "globex-admin-token")
	t.Setenv("MSP_TOKEN", strings.Repeat("m", 40))
	cfg := Config{
		Tenants: []Tenant{
			{ID: "acme", Name: "Acme", Hosts: []string{"acme.rewrap.example"}, DB: filepath.Join(dir, "acme.db"), AdminTokenEnv: "ACME_ADMIN"},
			{ID: "globex", Name: "Globex", Hosts: []string{"globex.rewrap.example", "rewrap.globex.example"}, DB: filepath.Join(dir, "globex.db"), AdminTokenEnv: "GLOBEX_ADMIN"},
		},
		MSP: &MSP{Host: "msp.rewrap.example", TokenEnv: "MSP_TOKEN"},
	}
	r, err := New(cfg, func(tn Tenant) (*server.Server, error) {
		return server.New(server.Config{DBPath: tn.DB, AuditKeyFile: tn.AuditKey, AdminToken: getenv(tn.AdminTokenEnv)})
	})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(r)
	t.Cleanup(func() { hs.Close(); r.Close() })
	return r, hs
}

func do(t *testing.T, hs *httptest.Server, host, method, path, token string, body any) (int, string) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = strings.NewReader(string(b))
	}
	req, _ := http.NewRequest(method, hs.URL+path, rd)
	req.Host = host
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-Forwarded-Host", "globex.rewrap.example") // ignored
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// Each tenant is a separate organization: its own data, tokens and agents.
func TestTenantsAreIsolated(t *testing.T) {
	_, hs := twoTenants(t)
	acme, globex := "acme.rewrap.example", "globex.rewrap.example:443"
	res := &scan.Result{Tool: "rewrap", Source: "/acme/data", Findings: []scan.Finding{{Location: "/acme/data/secret.gpg", Format: "OpenPGP message", Risk: algo.RiskCritical, QuantumVulnerable: true}}}
	if code, b := do(t, hs, acme, "POST", "/api/v1/scans/import", "acme-admin-token", res); code != 201 {
		t.Fatalf("import: %d %s", code, b)
	}
	if code, _ := do(t, hs, globex, "GET", "/api/v1/overview", "acme-admin-token", nil); code != 401 {
		t.Errorf("acme's token at globex: %d, want 401", code)
	}
	_, b := do(t, hs, globex, "GET", "/api/v1/inventory", "globex-admin-token", nil)
	if strings.Contains(b, "/acme/") {
		t.Errorf("globex sees acme's findings: %s", b)
	}
	if code, _ := do(t, hs, "rewrap.globex.example", "GET", "/api/v1/overview", "globex-admin-token", nil); code != 200 {
		t.Errorf("globex's second host: %d", code)
	}
	if code, b := do(t, hs, "unknown.example", "GET", "/api/v1/overview", "acme-admin-token", nil); code != 404 || strings.Contains(b, "acme") {
		t.Errorf("unknown host: %d %s", code, b)
	}
	// An agent registered at one tenant has no standing at another.
	var a api.AgentCreated
	_, b = do(t, hs, acme, "POST", "/api/v1/agents", "acme-admin-token", map[string]string{"name": "edge"})
	json.Unmarshal([]byte(b), &a)
	if code, _ := do(t, hs, globex, "POST", "/api/v1/agent/jobs/claim", a.Token, nil); code != 401 {
		t.Errorf("acme's agent at globex: %d", code)
	}

	// The MSP view: numbers per tenant, only with the MSP token, only on
	// its own host.
	msp := "msp.rewrap.example"
	if code, _ := do(t, hs, msp, "GET", "/msp/v1/tenants", "acme-admin-token", nil); code != 401 {
		t.Errorf("MSP view with a tenant token: %d", code)
	}
	if code, _ := do(t, hs, acme, "GET", "/msp/v1/tenants", strings.Repeat("m", 40), nil); code == 200 {
		t.Error("the MSP view is served on a tenant's host")
	}
	code, b := do(t, hs, msp, "GET", "/msp/v1/tenants", strings.Repeat("m", 40), nil)
	var sums []TenantSummary
	json.Unmarshal([]byte(b), &sums)
	if code != 200 || len(sums) != 2 || sums[0].ID != "acme" || sums[0].Findings != 1 || sums[0].ByRisk["critical"] != 1 || sums[1].Findings != 0 {
		t.Errorf("MSP view: %d %s", code, b)
	}
	if strings.Contains(b, "secret.gpg") {
		t.Error("the MSP view shows a tenant's findings")
	}
}

func TestTenantConfigChecks(t *testing.T) {
	t.Setenv("TEST_TOK_A", "same-token-value-0123456789abcdef")
	t.Setenv("TEST_TOK_B", "same-token-value-0123456789abcdef")
	base := func() Config {
		return Config{Tenants: []Tenant{
			{ID: "a", Hosts: []string{"a.example"}, DB: "a.db", AuditKey: "a.key"},
			{ID: "b", Hosts: []string{"b.example"}, DB: "b.db", AuditKey: "b.key"},
		}}
	}
	for name, mutate := range map[string]func(*Config){
		"shared host":             func(c *Config) { c.Tenants[1].Hosts = []string{"A.example"} },
		"shared database":         func(c *Config) { c.Tenants[1].DB = "a.db" },
		"shared key":              func(c *Config) { c.Tenants[1].AuditKey = "a.key" },
		"bad id":                  func(c *Config) { c.Tenants[1].ID = "B C" },
		"duplicate id":            func(c *Config) { c.Tenants[1].ID = "a" },
		"no hosts":                func(c *Config) { c.Tenants[1].Hosts = nil },
		"pg without key":          func(c *Config) { c.Tenants[1].DB, c.Tenants[1].AuditKey = "postgres://db/b", "" },
		"msp on a tenant":         func(c *Config) { c.MSP = &MSP{Host: "a.example", TokenEnv: "X"} },
		"same db, other spelling": func(c *Config) { c.Tenants[1].DB = "./sub/../a.db" },
		"same pg db, other spelling": func(c *Config) {
			c.Tenants[0].DB, c.Tenants[1].DB = "postgres://u@DB:5432/x", "postgres://v@db/x?sslmode=require"
			c.Tenants[0].AuditKey, c.Tenants[1].AuditKey = "a.key", "b.key"
		},
		"same key, other spelling": func(c *Config) { c.Tenants[1].AuditKey = "./a.key" },
		"shared ee config":         func(c *Config) { c.Tenants[0].EEConfig, c.Tenants[1].EEConfig = "ee.json", "./ee.json" },
		"same admin token": func(c *Config) {
			c.Tenants[0].AdminTokenEnv, c.Tenants[1].AdminTokenEnv = "TEST_TOK_A", "TEST_TOK_B"
		},
		"msp token is a tenant's": func(c *Config) {
			c.Tenants[0].AdminTokenEnv = "TEST_TOK_A"
			c.MSP = &MSP{Host: "msp.example", TokenEnv: "TEST_TOK_B"}
		},
	} {
		c := base()
		mutate(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := base().Validate(); err != nil {
		t.Error(err)
	}
}

func getenv(k string) string {
	if k == "" {
		return ""
	}
	return os.Getenv(k)
}
