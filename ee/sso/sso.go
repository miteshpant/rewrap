// Package sso adds OpenID Connect single sign-on (authorization code flow
// with PKCE) to the Rewrap server, mapping IdP groups to Rewrap roles.
// Works with Okta, Microsoft Entra ID, Google Workspace, Keycloak, Auth0 and
// any other OIDC provider.
//
// SPDX-License-Identifier: FSL-1.1-ALv2
package sso

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/miteshpant/rewrap/ee/access"
	"html"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/miteshpant/rewrap/ee/users"
	"github.com/miteshpant/rewrap/server"
	"github.com/miteshpant/rewrap/server/api"
)

// Config configures the OIDC client.
type Config struct {
	Issuer       string `json:"issuer"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	// ClientSecretEnv names the environment variable holding the client
	// secret when client_secret is empty (default REWRAP_OIDC_CLIENT_SECRET).
	// Tenants served by one process each need a variable of their own.
	ClientSecretEnv string            `json:"client_secret_env,omitempty"`
	RedirectURL     string            `json:"redirect_url"` // https://rewrap.example.com/auth/oidc/callback
	Scopes          []string          `json:"scopes,omitempty"`
	RoleClaim       string            `json:"role_claim,omitempty"` // default "groups"
	RoleMap         map[string]string `json:"role_map,omitempty"`   // claim value -> viewer|operator|admin
	// Access grants groups a role limited to some systems or business
	// units (and, without them, an organization-wide role). The top-level
	// "access" of the team configuration is added here.
	Access         []access.Grant `json:"access,omitempty"`
	DefaultRole    string         `json:"default_role,omitempty"`
	Admins         []string       `json:"admins,omitempty"` // emails that are always admin (bootstrap)
	AllowedDomains []string       `json:"allowed_domains,omitempty"`
	// AllowAnyDomain accepts an empty allowed_domains with a default_role
	// above viewer. Set it only when the identity provider admits your own
	// people and no one else: every account it signs in gets that role
	// across the organization.
	AllowAnyDomain bool `json:"allow_any_domain,omitempty"`
	// EmailVerifiedClaim names the boolean claim that must be true for the
	// email address to be trusted. Default "email_verified". Microsoft Entra
	// ID sends none: add the optional claim xms_edov (email domain owner
	// verified) to the app registration and set this to "xms_edov".
	EmailVerifiedClaim string `json:"email_verified_claim,omitempty"`
}

// SSO is a server extension.
type SSO struct {
	cfg   Config
	users *users.Users
	s     *server.Server

	mu       sync.Mutex
	provider *oidc.Provider
}

// New returns the extension; users must be registered too.
func New(cfg Config, u *users.Users) *SSO {
	if cfg.EmailVerifiedClaim == "" {
		cfg.EmailVerifiedClaim = "email_verified"
	}
	if cfg.RoleClaim == "" {
		cfg.RoleClaim = "groups"
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{oidc.ScopeOpenID, "email", "profile"}
	}
	return &SSO{cfg: cfg, users: u}
}

// Name implements server.Extension ("sso" makes the UI show the SSO button).
func (s *SSO) Name() string { return "sso" }

// Register implements server.Extension.
func (s *SSO) Register(srv *server.Server) error {
	if s.cfg.Issuer == "" || s.cfg.ClientID == "" || s.cfg.RedirectURL == "" {
		return errors.New("sso: issuer, client_id and redirect_url are required")
	}
	for _, r := range s.cfg.RoleMap {
		if !users.ValidRole(r) {
			return fmt.Errorf("sso: role_map: invalid role %q", r)
		}
	}
	if err := access.Validate(s.cfg.Access); err != nil {
		return fmt.Errorf("sso: %w", err)
	}
	if s.cfg.DefaultRole != "" && !users.ValidRole(s.cfg.DefaultRole) {
		return fmt.Errorf("sso: invalid default_role %q", s.cfg.DefaultRole)
	}
	if err := s.cfg.checkOpenDoor(); err != nil {
		return err
	}
	s.s = srv
	if err := srv.DB().ExecSchema(`CREATE TABLE IF NOT EXISTS ee_oidc_state (state TEXT PRIMARY KEY, nonce TEXT NOT NULL, verifier TEXT NOT NULL, created TEXT NOT NULL)`); err != nil {
		return err
	}
	srv.Handle("GET /auth/oidc/login", http.HandlerFunc(s.login))
	srv.Handle("GET /auth/oidc/callback", http.HandlerFunc(s.callback))
	return nil
}

// checkOpenDoor refuses a default_role above viewer without
// allowed_domains: the default role goes to everyone the identity provider
// signs in whom no group maps, organization-wide, and with no domain list
// that is any account on the identity provider, such as every user of a
// multi-tenant or public provider (QA SRV-3).
func (c Config) checkOpenDoor() error {
	if api.RoleRank(c.DefaultRole) <= api.RoleRank(api.RoleViewer) || len(c.AllowedDomains) > 0 || c.AllowAnyDomain {
		return nil
	}
	return fmt.Errorf("sso: default_role %q gives organization-wide %s access to every account the identity provider signs in whose groups map to no role, and allowed_domains is empty, so that is any account on the identity provider: "+
		"list your email domains in allowed_domains, lower default_role to viewer or leave it empty, or, if the identity provider admits only your own people, set \"allow_any_domain\": true", c.DefaultRole, c.DefaultRole)
}

// provider discovers the IdP lazily so the server starts even if it is down.
func (s *SSO) oauth(ctx context.Context) (*oidc.Provider, *oauth2.Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.provider == nil {
		p, err := oidc.NewProvider(ctx, s.cfg.Issuer)
		if err != nil {
			return nil, nil, fmt.Errorf("sso: discovery: %w", err)
		}
		s.provider = p
	}
	return s.provider, &oauth2.Config{ClientID: s.cfg.ClientID, ClientSecret: s.cfg.ClientSecret, RedirectURL: s.cfg.RedirectURL,
		Endpoint: s.provider.Endpoint(), Scopes: s.cfg.Scopes}, nil
}

const stateCookie = "rewrap_oidc_state"

func random() string {
	b := make([]byte, 24)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func page(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	fmt.Fprintf(w, `<!DOCTYPE html><meta charset="utf-8"><title>Rewrap sign-in</title><body style="font:15px system-ui;max-width:520px;margin:80px auto"><h1>Sign-in failed</h1><p>%s</p><p><a href="/">Back to Rewrap</a></p>`, html.EscapeString(msg))
}

func (s *SSO) login(w http.ResponseWriter, r *http.Request) {
	_, oc, err := s.oauth(r.Context())
	if err != nil {
		page(w, http.StatusBadGateway, "The identity provider is not reachable.")
		return
	}
	state, nonce, verifier := random(), random(), oauth2.GenerateVerifier()
	db := s.s.DB()
	db.Exec(`DELETE FROM ee_oidc_state WHERE created < ?`, time.Now().Add(-10*time.Minute).UTC().Format(time.RFC3339Nano))
	if _, err := db.Exec(`INSERT INTO ee_oidc_state(state, nonce, verifier, created) VALUES(?,?,?,?)`, state, nonce, verifier, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		page(w, 500, "Could not start sign-in.")
		return
	}
	// Bind the sign-in to this browser: the callback must come back with the
	// same state in this cookie (prevents login CSRF with a stolen callback URL).
	http.SetCookie(w, &http.Cookie{Name: stateCookie, Value: state, Path: "/auth/oidc", MaxAge: 600,
		HttpOnly: true, Secure: s.users.SecureCookies(), SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, oc.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), http.StatusFound)
}

func (s *SSO) callback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if e := r.URL.Query().Get("error"); e != "" {
		page(w, http.StatusForbidden, "The identity provider refused the sign-in: "+e)
		return
	}
	state := r.URL.Query().Get("state")
	c, cerr := r.Cookie(stateCookie)
	http.SetCookie(w, &http.Cookie{Name: stateCookie, Value: "", Path: "/auth/oidc", MaxAge: -1, HttpOnly: true, Secure: s.users.SecureCookies()})
	if cerr != nil || subtle.ConstantTimeCompare([]byte(c.Value), []byte(state)) != 1 {
		page(w, http.StatusBadRequest, "This sign-in was started in another browser or has expired. Start again.")
		return
	}
	var nonce, verifier, created string
	db := s.s.DB()
	err := db.QueryRow(`SELECT nonce, verifier, created FROM ee_oidc_state WHERE state = ?`, state).Scan(&nonce, &verifier, &created)
	db.Exec(`DELETE FROM ee_oidc_state WHERE state = ?`, state) // single use
	if errors.Is(err, sql.ErrNoRows) || err != nil {
		page(w, http.StatusBadRequest, "This sign-in link is invalid or was already used. Start again.")
		return
	}
	if t, _ := time.Parse(time.RFC3339Nano, created); time.Since(t) > 10*time.Minute {
		page(w, http.StatusBadRequest, "The sign-in took too long. Start again.")
		return
	}
	provider, oc, err := s.oauth(ctx)
	if err != nil {
		page(w, http.StatusBadGateway, "The identity provider is not reachable.")
		return
	}
	tok, err := oc.Exchange(ctx, r.URL.Query().Get("code"), oauth2.VerifierOption(verifier))
	if err != nil {
		page(w, http.StatusBadRequest, "The authorization code was not accepted.")
		return
	}
	raw, _ := tok.Extra("id_token").(string)
	idt, err := provider.Verifier(&oidc.Config{ClientID: s.cfg.ClientID}).Verify(ctx, raw)
	if err != nil || idt.Nonce != nonce {
		page(w, http.StatusBadRequest, "The identity token could not be verified.")
		return
	}
	var claims map[string]any
	if err := idt.Claims(&claims); err != nil {
		page(w, http.StatusBadRequest, "The identity token is malformed.")
		return
	}
	email, _ := claims["email"].(string)
	name, _ := claims["name"].(string)
	verified := isTrue(claims[s.cfg.EmailVerifiedClaim])
	if email == "" || !verified {
		page(w, http.StatusForbidden, "Your account has no verified email address.")
		return
	}
	if !s.domainAllowed(email) {
		page(w, http.StatusForbidden, "Your email domain is not allowed to sign in.")
		return
	}
	role, scope := s.role(email, claims)
	if role == "" && s.users.Managed(idt.Issuer+"|"+idt.Subject, email) {
		// SCIM decides this account's access; the account's own state
		// (disabled or not) is checked below.
		role, scope = api.RoleViewer, nil
	}
	if role == "" {
		// The identity provider no longer grants a role: revoke what the
		// account already has (sessions and API tokens), not just this sign-in.
		s.users.Deprovision(idt.Issuer+"|"+idt.Subject, "no role mapping at sign-in")
		s.s.Audit(email+" <"+idt.Issuer+"|"+idt.Subject+">", "auth.denied", idt.Subject, "no role mapping")
		page(w, http.StatusForbidden, "Your account is not assigned a Rewrap role. Ask an administrator.")
		return
	}
	u, err := s.users.UpsertAccess(idt.Issuer+"|"+idt.Subject, email, name, role, scope)
	if err != nil {
		page(w, 500, "Could not create your account.")
		return
	}
	if u.Disabled {
		page(w, http.StatusForbidden, "Your account is disabled.")
		return
	}
	sid, err := s.users.NewSession(u.ID)
	if err != nil {
		page(w, 500, "Could not start a session.")
		return
	}
	s.users.SetCookie(w, sid)
	s.s.Audit(email+" <"+u.ID+">", "auth.login", u.ID, "sso role="+u.Role)
	http.Redirect(w, r, "/", http.StatusFound)
}

func (s *SSO) domainAllowed(email string) bool {
	if len(s.cfg.AllowedDomains) == 0 {
		return true
	}
	_, domain, _ := strings.Cut(strings.ToLower(email), "@")
	for _, d := range s.cfg.AllowedDomains {
		if strings.EqualFold(d, domain) {
			return true
		}
	}
	return false
}

// role picks the access granted by the admin list or the role claim: the
// highest organization-wide role, or else the scoped grants (see
// ee/access).
func (s *SSO) role(email string, claims map[string]any) (string, *api.Scope) {
	for _, a := range s.cfg.Admins {
		if strings.EqualFold(a, email) {
			return api.RoleAdmin, nil
		}
	}
	var values []string
	switch v := claims[s.cfg.RoleClaim].(type) {
	case string:
		values = []string{v}
	case []any:
		for _, x := range v {
			if s, ok := x.(string); ok {
				values = append(values, s)
			}
		}
	}
	return access.Resolve(values, s.cfg.RoleMap, s.cfg.Access, s.cfg.DefaultRole)
}

// isTrue accepts a JSON boolean true, or the strings "true" and "1" that
// some identity providers send for boolean claims.
func isTrue(v any) bool {
	switch v := v.(type) {
	case bool:
		return v
	case string:
		return v == "true" || v == "1"
	}
	return false
}
