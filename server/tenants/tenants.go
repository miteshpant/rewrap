// Package tenants lets one rewrap-server serve several organizations, as a
// managed-service provider does for its customers. Each tenant is a
// complete Rewrap server of its own: its own database, audit key, admin
// token, team configuration and agents, reached at its own hostname. Nothing
// is shared between tenants but the process; a request reaches the tenant
// its Host header names, or nobody.
//
// The provider gets one view across them: GET /msp/v1/tenants on the MSP
// hostname, with the MSP token, lists each tenant's exposure without
// opening any tenant's data beyond those numbers.
//
// SPDX-License-Identifier: FSL-1.1-ALv2
package tenants

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/server"
)

// Tenant is one organization.
type Tenant struct {
	ID    string   `json:"id"`    // a-z, 0-9 and -, used in logs and the MSP view
	Name  string   `json:"name"`  // shown in the MSP view
	Hosts []string `json:"hosts"` // the hostnames its people and agents use
	DB    string   `json:"db"`    // SQLite file or postgres:// URL: one database per tenant
	// AuditKey is the tenant's own audit key file (required with
	// PostgreSQL). Keys are never shared between tenants.
	AuditKey string `json:"audit_key,omitempty"`
	// AdminTokenEnv names the environment variable holding the tenant's
	// bootstrap admin token.
	AdminTokenEnv string `json:"admin_token_env,omitempty"`
	// EEConfig is the tenant's team configuration file (single sign-on,
	// SCIM, tickets), as REWRAP_EE_CONFIG is for a single server.
	EEConfig  string `json:"ee_config,omitempty"`
	KeepScans int    `json:"keep_scans,omitempty"`
	// PrivateOutbound lets the tenant's administrators point a ticket
	// tracker or alert webhook set in the browser at private addresses (the
	// provider's own network). Off by default: they reach only public
	// internet addresses.
	PrivateOutbound bool `json:"private_outbound,omitempty"`
}

// MSP is the provider's own view.
type MSP struct {
	Host     string `json:"host"`      // the hostname of the MSP view
	TokenEnv string `json:"token_env"` // the environment variable holding its token
}

// Config is the tenants file.
type Config struct {
	Tenants []Tenant `json:"tenants"`
	MSP     *MSP     `json:"msp,omitempty"`
}

var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// Load reads and checks a tenants file.
func Load(path string) (Config, error) {
	var c Config
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("tenants %s: %w", path, err)
	}
	return c, c.Validate()
}

// Validate checks that tenants are distinct and each has what it needs.
func (c Config) Validate() error {
	if len(c.Tenants) == 0 {
		return errors.New("tenants: no tenants")
	}
	ids, hosts, dbs := map[string]bool{}, map[string]string{}, map[string]string{}
	for _, t := range c.Tenants {
		if !idPattern.MatchString(t.ID) {
			return fmt.Errorf("tenants: id %q: use a-z, 0-9 and -", t.ID)
		}
		if ids[t.ID] {
			return fmt.Errorf("tenants: id %q appears twice", t.ID)
		}
		ids[t.ID] = true
		if len(t.Hosts) == 0 {
			return fmt.Errorf("tenants: %s: hosts are required", t.ID)
		}
		for _, h := range t.Hosts {
			h = strings.ToLower(h)
			if o, ok := hosts[h]; ok {
				return fmt.Errorf("tenants: host %s belongs to both %s and %s", h, o, t.ID)
			}
			hosts[h] = t.ID
		}
		if t.DB == "" {
			return fmt.Errorf("tenants: %s: db is required", t.ID)
		}
		if o, ok := dbs[dbKey(t.DB)]; ok {
			return fmt.Errorf("tenants: %s and %s share a database: each tenant needs its own", o, t.ID)
		}
		dbs[dbKey(t.DB)] = t.ID
		if server.IsPostgres(t.DB) && t.AuditKey == "" {
			return fmt.Errorf("tenants: %s: audit_key is required with PostgreSQL", t.ID)
		}
	}
	// Nothing that grants access may be shared: a tenant's audit key, team
	// configuration (which holds its SCIM token and single sign-on) and
	// admin token are its own, and none is the MSP's token.
	keys, confs, tokens := map[string]string{}, map[string]string{}, map[string]string{}
	token := func(env, owner string) error {
		v := os.Getenv(env)
		if v == "" {
			return nil
		}
		if o, ok := tokens[v]; ok {
			return fmt.Errorf("tenants: %s and %s use the same token: each needs its own", o, owner)
		}
		tokens[v] = owner
		return nil
	}
	for _, t := range c.Tenants {
		if t.AuditKey != "" {
			k := fileKey(t.AuditKey)
			if o, ok := keys[k]; ok {
				return fmt.Errorf("tenants: %s and %s share an audit key: each tenant needs its own", o, t.ID)
			}
			keys[k] = t.ID
		}
		if t.EEConfig != "" {
			k := fileKey(t.EEConfig)
			if o, ok := confs[k]; ok {
				return fmt.Errorf("tenants: %s and %s share a team configuration (ee_config): each tenant needs its own, so a SCIM token or sign-in for one cannot reach the other", o, t.ID)
			}
			confs[k] = t.ID
		}
		if t.AdminTokenEnv != "" {
			if err := token(t.AdminTokenEnv, t.ID); err != nil {
				return err
			}
		}
	}
	// Separate team configuration files can still name the same secret:
	// SCIM's token defaults to REWRAP_SCIM_TOKEN and the single sign-on
	// client secret to REWRAP_OIDC_CLIENT_SECRET, which every tenant
	// shares. A SCIM token valid at two tenants lets one tenant's identity
	// provider (or anyone holding its token) create accounts at the other.
	creds := map[string]string{}
	for _, t := range c.Tenants {
		if t.EEConfig == "" {
			continue
		}
		tc, err := readTeamCredentials(t.EEConfig)
		if err != nil {
			continue // the server reports an unreadable file when it loads it
		}
		for _, cr := range tc {
			if cr.value == "" {
				continue
			}
			if o, ok := creds[cr.value]; ok {
				return fmt.Errorf("tenants: %s and %s's %s are the same: each tenant needs its own (%s)", o, t.ID, cr.what, cr.hint)
			}
			if o, ok := tokens[cr.value]; ok {
				return fmt.Errorf("tenants: %s's %s is also %s's token: each needs its own", t.ID, cr.what, o)
			}
			creds[cr.value] = t.ID + "'s " + cr.what
		}
	}
	if c.MSP != nil {
		if c.MSP.Host == "" || c.MSP.TokenEnv == "" {
			return errors.New("tenants: msp needs host and token_env")
		}
		if o, ok := hosts[strings.ToLower(c.MSP.Host)]; ok {
			return fmt.Errorf("tenants: the MSP host is also %s's", o)
		}
		if err := token(c.MSP.TokenEnv, "the MSP view"); err != nil {
			return err
		}
		if o, ok := creds[os.Getenv(c.MSP.TokenEnv)]; ok && os.Getenv(c.MSP.TokenEnv) != "" {
			return fmt.Errorf("tenants: the MSP view's token is also %s: each needs its own", o)
		}
	}
	return nil
}

type teamCredential struct{ what, value, hint string }

// readTeamCredentials reads the secrets a tenant's team configuration
// grants access with, resolved as the server resolves them: the SCIM token
// and the single sign-on client secret. Only those fields are read; the
// server checks the rest of the file when it loads it.
func readTeamCredentials(path string) ([]teamCredential, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f struct {
		SCIM *struct {
			TokenEnv string `json:"token_env"`
		} `json:"scim"`
		SSO *struct {
			Issuer          string `json:"issuer"`
			ClientID        string `json:"client_id"`
			ClientSecret    string `json:"client_secret"`
			ClientSecretEnv string `json:"client_secret_env"`
		} `json:"sso"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	var out []teamCredential
	if f.SCIM != nil {
		env := f.SCIM.TokenEnv
		if env == "" {
			env = "REWRAP_SCIM_TOKEN"
		}
		out = append(out, teamCredential{"SCIM token (" + env + ")", os.Getenv(env), "set scim.token_env in each tenant's ee_config to a variable of its own"})
	}
	if f.SSO != nil {
		v := f.SSO.ClientSecret
		src := "client_secret"
		if v == "" && f.SSO.ClientSecretEnv != "" {
			v, src = os.Getenv(f.SSO.ClientSecretEnv), f.SSO.ClientSecretEnv
		}
		if v == "" {
			v, src = os.Getenv("REWRAP_OIDC_CLIENT_SECRET"), "REWRAP_OIDC_CLIENT_SECRET"
		}
		out = append(out, teamCredential{"single sign-on client secret (" + src + ")", v, "register a sign-in client for each tenant at the identity provider, and set sso.client_secret_env in each tenant's ee_config to a variable of its own"})
	}
	return out, nil
}

// fileKey names a file the same however its path is written.
func fileKey(p string) string {
	if a, err := filepath.Abs(p); err == nil {
		p = a
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	return filepath.Clean(p)
}

// dbKey names a database the same however it is written: a SQLite file by
// its path, a PostgreSQL database by host, port and name.
func dbKey(db string) string {
	if !server.IsPostgres(db) {
		return "file:" + fileKey(db)
	}
	u, err := url.Parse(db)
	if err != nil {
		return db
	}
	port := u.Port()
	if port == "" {
		port = "5432"
	}
	return "pg:" + strings.ToLower(u.Hostname()) + ":" + port + "/" + strings.TrimPrefix(u.Path, "/")
}

// Router sends each request to its tenant's server.
type Router struct {
	byHost   map[string]*entry
	tenants  []*entry
	mspHost  string
	mspToken string
}

type entry struct {
	t Tenant
	s *server.Server
	h http.Handler
}

// New builds the router. open creates each tenant's server (with its
// extensions loaded); New closes those already opened if one fails.
func New(c Config, open func(Tenant) (*server.Server, error)) (*Router, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	r := &Router{byHost: map[string]*entry{}}
	if c.MSP != nil {
		r.mspHost = strings.ToLower(c.MSP.Host)
		r.mspToken = os.Getenv(c.MSP.TokenEnv)
		if len(r.mspToken) < 32 {
			return nil, fmt.Errorf("tenants: set %s to a random token of at least 32 characters", c.MSP.TokenEnv)
		}
	}
	for _, t := range c.Tenants {
		s, err := open(t)
		if err != nil {
			r.Close()
			return nil, fmt.Errorf("tenant %s: %w", t.ID, err)
		}
		e := &entry{t: t, s: s, h: s.Handler()}
		r.tenants = append(r.tenants, e)
		for _, h := range t.Hosts {
			r.byHost[strings.ToLower(h)] = e
		}
	}
	return r, nil
}

// Servers returns each tenant's server, by tenant ID.
func (r *Router) Servers() map[string]*server.Server {
	out := map[string]*server.Server{}
	for _, e := range r.tenants {
		out[e.t.ID] = e.s
	}
	return out
}

// Close closes every tenant's server.
func (r *Router) Close() error {
	var first error
	for _, e := range r.tenants {
		if err := e.s.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func hostOf(r *http.Request) string {
	h := r.Host
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

// ServeHTTP implements http.Handler. Only the Host header decides the
// tenant: forwarding headers a client can set are ignored.
func (r *Router) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	host := hostOf(req)
	if r.mspHost != "" && host == r.mspHost {
		r.serveMSP(w, req)
		return
	}
	e := r.byHost[host]
	if e == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"error":"no Rewrap organization is served at this address"}` + "\n"))
		return
	}
	e.h.ServeHTTP(w, req)
}

// TenantSummary is one tenant in the MSP view.
type TenantSummary struct {
	ID                string         `json:"id"`
	Name              string         `json:"name,omitempty"`
	Hosts             []string       `json:"hosts"`
	Score             int            `json:"score"`
	Assessment        string         `json:"assessment"`
	Sources           int            `json:"sources"`
	Objects           int            `json:"objects"`
	Findings          int            `json:"findings"`
	QuantumVulnerable int            `json:"quantum_vulnerable"`
	ByRisk            map[string]int `json:"by_risk"`
	AgentsOnline      int            `json:"agents_online"`
	AgentsTotal       int            `json:"agents_total"`
	JobsActive        int            `json:"jobs_active"`
	LastScan          *time.Time     `json:"last_scan,omitempty"`
	Error             string         `json:"error,omitempty"`
}

func (r *Router) serveMSP(w http.ResponseWriter, req *http.Request) {
	tok, ok := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer ")
	if !ok || subtle.ConstantTimeCompare([]byte(strings.TrimSpace(tok)), []byte(r.mspToken)) != 1 {
		server.WriteError(w, 401, "MSP token required")
		return
	}
	if req.Method != http.MethodGet || req.URL.Path != "/msp/v1/tenants" {
		server.WriteError(w, 404, "the MSP view serves GET /msp/v1/tenants")
		return
	}
	out := []TenantSummary{}
	for _, e := range r.tenants {
		ts := TenantSummary{ID: e.t.ID, Name: e.t.Name, Hosts: e.t.Hosts}
		ov, err := e.s.Overview()
		if err != nil {
			ts.Error = "overview unavailable"
		} else {
			ts.Score, ts.Assessment, ts.Sources, ts.Objects = ov.Score, ov.Assessment, ov.Sources, ov.Objects
			ts.Findings, ts.QuantumVulnerable, ts.ByRisk = ov.Findings, ov.QuantumVulnerable, ov.ByRisk
			ts.AgentsOnline, ts.AgentsTotal, ts.JobsActive = ov.AgentsOnline, ov.AgentsTotal, ov.JobsActive
			for _, l := range ov.Latest {
				if ts.LastScan == nil || l.Finished.After(*ts.LastScan) {
					t := l.Finished
					ts.LastScan = &t
				}
			}
		}
		out = append(out, ts)
	}
	server.WriteJSON(w, 200, out)
}
