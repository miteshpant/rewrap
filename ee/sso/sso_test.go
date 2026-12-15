package sso

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"github.com/miteshpant/rewrap/server/servertest"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/miteshpant/rewrap/ee/users"
	"github.com/miteshpant/rewrap/server"
	"github.com/miteshpant/rewrap/server/api"
)

// fakeIdP is a minimal OpenID Connect provider.
type fakeIdP struct {
	srv    *httptest.Server
	key    *rsa.PrivateKey
	mu     sync.Mutex
	codes  map[string]map[string]any // code -> claims
	pkce   map[string]string         // code -> challenge
	nonces map[string]string         // code -> nonce
}

func newIdP(t *testing.T) *fakeIdP {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	f := &fakeIdP{key: k, codes: map[string]map[string]any{}, pkce: map[string]string{}, nonces: map[string]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"issuer": f.srv.URL, "authorization_endpoint": f.srv.URL + "/authorize", "token_endpoint": f.srv.URL + "/token",
			"jwks_uri": f.srv.URL + "/jwks", "id_token_signing_alg_values_supported": []string{"RS256"},
			"response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &k.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		code, verifier := r.Form.Get("code"), r.Form.Get("code_verifier")
		f.mu.Lock()
		claims, ok := f.codes[code]
		challenge := f.pkce[code]
		nonce := f.nonces[code]
		delete(f.codes, code)
		f.mu.Unlock()
		sum := sha256.Sum256([]byte(verifier))
		if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != challenge {
			w.WriteHeader(400)
			io.WriteString(w, `{"error":"invalid_grant"}`)
			return
		}
		c := map[string]any{"iss": f.srv.URL, "aud": "rewrap", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(), "nonce": nonce}
		for k, v := range claims {
			c[k] = v
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": f.sign(t, c)})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeIdP) sign(t *testing.T, claims map[string]any) string {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: f.key}, (&jose.SignerOptions{}).WithHeader("kid", "k1"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(claims)
	obj, err := signer.Sign(b)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := obj.CompactSerialize()
	return s
}

type env struct {
	t   *testing.T
	idp *fakeIdP
	srv *httptest.Server
	c   *http.Client
}

func setup(t *testing.T, mutate func(*Config)) *env {
	idp := newIdP(t)
	db, key := servertest.DB(t)
	s, err := server.New(server.Config{DBPath: db, AuditKeyFile: key, AdminToken: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	u := users.New(users.Config{InsecureCookie: true}) // plain-HTTP test server
	var hs *httptest.Server
	hs = httptest.NewUnstartedServer(s.Handler())
	hs.Start()
	cfg := Config{Issuer: idp.srv.URL, ClientID: "rewrap", ClientSecret: "secret", RedirectURL: hs.URL + "/auth/oidc/callback",
		RoleMap: map[string]string{"rewrap-admins": api.RoleAdmin, "rewrap-ops": api.RoleOperator}, DefaultRole: api.RoleViewer}
	if mutate != nil {
		mutate(&cfg)
	}
	if err := s.Use(u, New(cfg, u)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { hs.Close(); s.Close() })
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &env{t, idp, hs, c}
}

// login walks the authorization-code flow as a browser would.
func (e *env) login(claims map[string]any) *http.Response {
	e.t.Helper()
	resp, err := e.c.Get(e.srv.URL + "/auth/oidc/login")
	if err != nil {
		e.t.Fatal(err)
	}
	if resp.StatusCode != http.StatusFound {
		e.t.Fatalf("login: %d", resp.StatusCode)
	}
	auth, _ := url.Parse(resp.Header.Get("Location"))
	q := auth.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" || q.Get("state") == "" {
		e.t.Fatalf("authorization request lacks PKCE/nonce/state: %s", auth)
	}
	code := "code-" + q.Get("state")[:8]
	e.idp.mu.Lock()
	e.idp.codes[code], e.idp.pkce[code], e.idp.nonces[code] = claims, q.Get("code_challenge"), q.Get("nonce")
	e.idp.mu.Unlock()
	resp, err = e.c.Get(e.srv.URL + "/auth/oidc/callback?code=" + code + "&state=" + url.QueryEscape(q.Get("state")))
	if err != nil {
		e.t.Fatal(err)
	}
	return resp
}

func (e *env) me() (int, api.Principal) {
	resp, err := e.c.Get(e.srv.URL + "/api/v1/me")
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var p api.Principal
	json.NewDecoder(resp.Body).Decode(&p)
	return resp.StatusCode, p
}

func TestLoginMapsGroupsToRoles(t *testing.T) {
	e := setup(t, nil)
	resp := e.login(map[string]any{"sub": "u1", "email": "ops@example.com", "email_verified": true, "name": "Ops", "groups": []string{"staff", "rewrap-ops"}})
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/" {
		t.Fatalf("callback: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	code, p := e.me()
	if code != 200 || p.Role != api.RoleOperator || p.Email != "ops@example.com" {
		t.Fatalf("me: %d %+v", code, p)
	}
}

func TestDefaultRoleAndAdminList(t *testing.T) {
	e := setup(t, func(c *Config) { c.Admins = []string{"boss@example.com"} })
	e.login(map[string]any{"sub": "u2", "email": "boss@example.com", "email_verified": true})
	if _, p := e.me(); p.Role != api.RoleAdmin {
		t.Fatalf("listed admin got %q", p.Role)
	}
	e2 := setup(t, nil)
	e2.login(map[string]any{"sub": "u3", "email": "someone@example.com", "email_verified": true})
	if _, p := e2.me(); p.Role != api.RoleViewer {
		t.Fatalf("default role %q", p.Role)
	}
}

func TestRejections(t *testing.T) {
	e := setup(t, func(c *Config) { c.AllowedDomains = []string{"example.com"}; c.DefaultRole = "" })
	cases := []map[string]any{
		{"sub": "a", "email": "x@evil.com", "email_verified": true, "groups": []string{"rewrap-ops"}},     // wrong domain
		{"sub": "b", "email": "x@example.com", "email_verified": false, "groups": []string{"rewrap-ops"}}, // unverified
		{"sub": "c", "email": "x@example.com", "email_verified": true, "groups": []string{"staff"}},       // no role and no default
	}
	for i, claims := range cases {
		resp := e.login(claims)
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("case %d: %d", i, resp.StatusCode)
		}
		if code, _ := e.me(); code != 401 {
			t.Errorf("case %d: signed in anyway", i)
		}
	}
}

func TestStateIsSingleUseAndChecked(t *testing.T) {
	e := setup(t, nil)
	resp, _ := e.c.Get(e.srv.URL + "/auth/oidc/callback?code=x&state=forged")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("forged state: %d", resp.StatusCode)
	}
	if resp, _ := e.c.Get(e.srv.URL + "/api/v1/info"); resp != nil {
		var info struct{ Extensions []string }
		json.NewDecoder(resp.Body).Decode(&info)
		if !strings.Contains(strings.Join(info.Extensions, ","), "sso") {
			t.Fatalf("info does not advertise sso: %v", info.Extensions)
		}
	}
}

// Login CSRF: a callback URL started in the attacker's browser must not
// complete in the victim's.
func TestStateIsBoundToTheBrowser(t *testing.T) {
	e := setup(t, nil)
	resp, err := e.c.Get(e.srv.URL + "/auth/oidc/login")
	if err != nil {
		t.Fatal(err)
	}
	auth, _ := url.Parse(resp.Header.Get("Location"))
	q := auth.Query()
	code := "code-" + q.Get("state")[:8]
	e.idp.mu.Lock()
	e.idp.codes[code], e.idp.pkce[code], e.idp.nonces[code] = map[string]any{"sub": "attacker", "email": "attacker@example.com", "email_verified": true}, q.Get("code_challenge"), q.Get("nonce")
	e.idp.mu.Unlock()
	victimJar, _ := cookiejar.New(nil)
	victim := &http.Client{Jar: victimJar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, _ = victim.Get(e.srv.URL + "/auth/oidc/callback?code=" + code + "&state=" + url.QueryEscape(q.Get("state")))
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("callback from another browser accepted: %d", resp.StatusCode)
	}
}

// A user whose IdP role mapping is removed loses access everywhere,
// including personal API tokens.
func TestLosingTheRoleDisablesTheAccount(t *testing.T) {
	mapped := true
	e := setup(t, func(c *Config) { c.DefaultRole = "" })
	claims := func() map[string]any {
		g := []string{"staff"}
		if mapped {
			g = append(g, "rewrap-ops")
		}
		return map[string]any{"sub": "u9", "email": "leaver@example.com", "email_verified": true, "groups": g}
	}
	e.login(claims())
	req, _ := http.NewRequest("POST", e.srv.URL+"/api/v1/ee/tokens", strings.NewReader(`{"name":"ci","role":"viewer"}`))
	req.Header.Set("X-Rewrap-CSRF", "1")
	resp, err := e.c.Do(req)
	if err != nil || resp.StatusCode != 201 {
		t.Fatalf("create token: %v %v", err, resp.StatusCode)
	}
	var tok struct {
		Secret string `json:"token"`
	}
	json.NewDecoder(resp.Body).Decode(&tok)
	req, _ = http.NewRequest("GET", e.srv.URL+"/api/v1/me", nil)
	req.Header.Set("Authorization", "Bearer "+tok.Secret)
	if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != 200 {
		t.Fatalf("fresh token rejected: %d", resp.StatusCode)
	}

	mapped = false
	e.login(claims()) // the IdP no longer maps the user
	req, _ = http.NewRequest("GET", e.srv.URL+"/api/v1/me", nil)
	req.Header.Set("Authorization", "Bearer "+tok.Secret)
	resp, _ = http.DefaultClient.Do(req)
	if resp.StatusCode != 401 {
		t.Fatalf("token of a user whose role was removed still works: %d", resp.StatusCode)
	}
}

// Microsoft Entra ID sends no email_verified claim, and its email claim is
// not verified by default. With email_verified_claim set to "xms_edov"
// (Entra's "email domain owner verified" optional claim), sign-in works
// only when Entra vouches for the address.
func TestEntraVerifiedEmailClaim(t *testing.T) {
	entra := map[string]any{"sub": "e1", "email": "ops@example.com", "groups": []string{"rewrap-ops"}, "xms_edov": true}
	e := setup(t, nil)
	if resp := e.login(entra); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("default config accepted a token without email_verified: %d", resp.StatusCode)
	}
	e = setup(t, func(c *Config) { c.EmailVerifiedClaim = "xms_edov" })
	if resp := e.login(entra); resp.StatusCode == http.StatusForbidden {
		t.Fatal("xms_edov=true refused")
	}
	if code, p := e.me(); code != 200 || p.Email != "ops@example.com" {
		t.Fatalf("not signed in: %d %+v", code, p)
	}
	for i, c := range []map[string]any{
		{"sub": "e2", "email": "x@example.com", "groups": []string{"rewrap-ops"}},                         // claim missing
		{"sub": "e3", "email": "x@example.com", "groups": []string{"rewrap-ops"}, "xms_edov": false},      // not verified
		{"sub": "e4", "email": "x@example.com", "groups": []string{"rewrap-ops"}, "email_verified": true}, // wrong claim
	} {
		e := setup(t, func(c *Config) { c.EmailVerifiedClaim = "xms_edov" })
		if resp := e.login(c); resp.StatusCode != http.StatusForbidden {
			t.Errorf("case %d accepted: %d", i, resp.StatusCode)
		}
	}
}

// QA SRV-3: a default role above viewer with no domain list hands
// organization-wide access to any account on the identity provider, so the
// server refuses to start with it unless told the provider admits only the
// organization's people.
func TestOpenDoorDefaultRoleIsRefused(t *testing.T) {
	base := Config{Issuer: "https://idp.example.com", ClientID: "rewrap", RedirectURL: "https://rewrap.example.com/auth/oidc/callback"}
	for _, tc := range []struct {
		role    string
		domains []string
		anyDom  bool
		ok      bool
	}{
		{"", nil, false, true},
		{api.RoleViewer, nil, false, true},
		{api.RoleOperator, nil, false, false},
		{api.RoleAdmin, nil, false, false},
		{api.RoleAdmin, []string{"example.com"}, false, true},
		{api.RoleOperator, nil, true, true},
	} {
		c := base
		c.DefaultRole, c.AllowedDomains, c.AllowAnyDomain = tc.role, tc.domains, tc.anyDom
		db, key := servertest.DB(t)
		s, err := server.New(server.Config{DBPath: db, AuditKeyFile: key, AdminToken: "admin"})
		if err != nil {
			t.Fatal(err)
		}
		u := users.New(users.Config{})
		err = s.Use(u, New(c, u))
		s.Close()
		if (err == nil) != tc.ok {
			t.Errorf("default_role %q, allowed_domains %v, allow_any_domain %v: err = %v", tc.role, tc.domains, tc.anyDom, err)
		}
		if err != nil && !strings.Contains(err.Error(), "allowed_domains") {
			t.Errorf("unclear error: %v", err)
		}
	}
}
