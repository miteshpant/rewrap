package users

import (
	"bytes"
	"encoding/json"
	"github.com/miteshpant/rewrap/server/servertest"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/server"
	"github.com/miteshpant/rewrap/server/api"
)

const admin = "admin-token"

type h struct {
	t   *testing.T
	s   *server.Server
	u   *Users
	srv *httptest.Server
}

func setup(t *testing.T) *h {
	t.Helper()
	db, key := servertest.DB(t)
	s, err := server.New(server.Config{DBPath: db, AuditKeyFile: key, AdminToken: admin})
	if err != nil {
		t.Fatal(err)
	}
	u := New(Config{SessionTTL: time.Hour})
	if err := s.Use(u); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(func() { srv.Close(); s.Close() })
	return &h{t, s, u, srv}
}

type creds struct {
	cookie, bearer string
	csrf           bool
}

func (x *h) do(method, path string, c creds, body any) (int, []byte) {
	x.t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, x.srv.URL+path, r)
	if c.cookie != "" {
		req.AddCookie(&http.Cookie{Name: CookieName, Value: c.cookie})
	}
	if c.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearer)
	}
	if c.csrf {
		req.Header.Set(CSRFHeader, "1")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		x.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func (x *h) login(subject, email, role string) (User, string) {
	x.t.Helper()
	u, err := x.u.Upsert(subject, email, "Test User", role)
	if err != nil {
		x.t.Fatal(err)
	}
	sid, err := x.u.NewSession(u.ID)
	if err != nil {
		x.t.Fatal(err)
	}
	return u, sid
}

func TestSessionAuthAndCSRF(t *testing.T) {
	x := setup(t)
	_, sid := x.login("iss|alice", "alice@example.com", api.RoleOperator)
	code, b := x.do("GET", "/api/v1/me", creds{cookie: sid}, nil)
	var me api.Principal
	json.Unmarshal(b, &me)
	if code != 200 || me.Role != api.RoleOperator || me.Email != "alice@example.com" {
		t.Fatalf("me: %d %s", code, b)
	}
	// Cookie-authenticated writes need the CSRF header.
	if code, _ := x.do("POST", "/api/v1/jobs", creds{cookie: sid}, map[string]string{}); code != 403 {
		t.Fatalf("write without CSRF header: %d", code)
	}
	if code, _ := x.do("POST", "/api/v1/jobs", creds{cookie: sid, csrf: true}, map[string]string{}); code != 400 {
		t.Fatalf("write with CSRF header should reach the handler (400 for empty body): %d", code)
	}
	// Operators cannot do admin things.
	if code, _ := x.do("PUT", "/api/v1/policies", creds{cookie: sid, csrf: true}, map[string]any{}); code != 403 {
		t.Fatalf("operator edited policies: %d", code)
	}
	if code, _ := x.do("GET", "/api/v1/me", creds{cookie: "forged"}, nil); code != 401 {
		t.Fatalf("forged session: %d", code)
	}
}

func TestPersonalTokens(t *testing.T) {
	x := setup(t)
	_, sid := x.login("iss|bob", "bob@example.com", api.RoleOperator)
	var tok TokenCreated
	code, b := x.do("POST", "/api/v1/ee/tokens", creds{cookie: sid, csrf: true}, map[string]string{"name": "ci", "role": "viewer"})
	if code != 201 || json.Unmarshal(b, &tok) != nil || tok.Secret == "" {
		t.Fatalf("create token: %d %s", code, b)
	}
	var me api.Principal
	_, b = x.do("GET", "/api/v1/me", creds{bearer: tok.Secret}, nil)
	json.Unmarshal(b, &me)
	if me.Role != api.RoleViewer {
		t.Fatalf("token role %q, want viewer", me.Role)
	}
	// Tokens never exceed the owner's role.
	if code, _ := x.do("POST", "/api/v1/ee/tokens", creds{cookie: sid, csrf: true}, map[string]string{"name": "x", "role": "admin"}); code != 400 {
		t.Fatalf("escalating token: %d", code)
	}
	var list []Token
	_, b = x.do("GET", "/api/v1/ee/tokens", creds{cookie: sid}, nil)
	json.Unmarshal(b, &list)
	if len(list) != 1 || list[0].Name != "ci" {
		t.Fatalf("list %s", b)
	}
	if code, _ := x.do("DELETE", "/api/v1/ee/tokens/"+list[0].ID, creds{cookie: sid, csrf: true}, nil); code != 200 {
		t.Fatalf("revoke: %d", code)
	}
	if code, _ := x.do("GET", "/api/v1/me", creds{bearer: tok.Secret}, nil); code != 401 {
		t.Fatalf("revoked token works: %d", code)
	}
}

func TestAdminManagesUsers(t *testing.T) {
	x := setup(t)
	carol, sid := x.login("iss|carol", "carol@example.com", api.RoleViewer)
	var us []User
	_, b := x.do("GET", "/api/v1/ee/users", creds{bearer: admin}, nil)
	json.Unmarshal(b, &us)
	if len(us) != 1 || us[0].Email != "carol@example.com" {
		t.Fatalf("users %s", b)
	}
	if code, _ := x.do("GET", "/api/v1/ee/users", creds{cookie: sid}, nil); code != 403 {
		t.Fatalf("viewer listed users: %d", code)
	}
	if code, b := x.do("PATCH", "/api/v1/ee/users/"+carol.ID, creds{bearer: admin}, map[string]any{"role": "admin"}); code != 200 {
		t.Fatalf("promote: %d %s", code, b)
	}
	var me api.Principal
	_, b = x.do("GET", "/api/v1/me", creds{cookie: sid}, nil)
	json.Unmarshal(b, &me)
	if me.Role != api.RoleAdmin {
		t.Fatalf("role change not applied to the live session: %s", b)
	}
	x.do("PATCH", "/api/v1/ee/users/"+carol.ID, creds{bearer: admin}, map[string]any{"disabled": true})
	if code, _ := x.do("GET", "/api/v1/me", creds{cookie: sid}, nil); code != 401 {
		t.Fatalf("disabled user still signed in: %d", code)
	}
	if code, _ := x.do("PATCH", "/api/v1/ee/users/"+carol.ID, creds{bearer: admin}, map[string]any{"role": "root"}); code != 400 {
		t.Fatalf("bad role accepted: %d", code)
	}
}

func TestSessionExpiryAndLogout(t *testing.T) {
	x := setup(t)
	u, sid := x.login("iss|dan", "dan@example.com", api.RoleViewer)
	x.s.DB().Exec(`UPDATE ee_sessions SET expires = ? WHERE user_id = ?`, time.Now().Add(-time.Minute).UTC().Format(time.RFC3339Nano), u.ID)
	if code, _ := x.do("GET", "/api/v1/me", creds{cookie: sid}, nil); code != 401 {
		t.Fatalf("expired session accepted: %d", code)
	}
	_, sid = x.login("iss|dan", "dan@example.com", api.RoleViewer)
	if code, _ := x.do("POST", "/auth/logout", creds{cookie: sid}, nil); code != 200 {
		t.Fatalf("logout: %d", code)
	}
	if code, _ := x.do("GET", "/api/v1/me", creds{cookie: sid}, nil); code != 401 {
		t.Fatalf("session survives logout: %d", code)
	}
}

func TestUpsertKeepsAdminAssignedRole(t *testing.T) {
	x := setup(t)
	u, _ := x.login("iss|erin", "erin@example.com", api.RoleViewer)
	x.do("PATCH", "/api/v1/ee/users/"+u.ID, creds{bearer: admin}, map[string]any{"role": "operator", "role_locked": true})
	again, _ := x.u.Upsert("iss|erin", "erin@example.com", "Erin", api.RoleViewer)
	if again.Role != api.RoleOperator {
		t.Fatalf("SSO login overwrote a locked role: %s", again.Role)
	}
}

func TestTokensHaveAMaximumLifetime(t *testing.T) {
	x := setup(t)
	_, sid := x.login("iss|amy", "amy@example.com", api.RoleOperator)
	for _, body := range []map[string]any{{"name": "forever", "role": "viewer"}, {"name": "long", "role": "viewer", "expires_days": 5000}} {
		code, b := x.do("POST", "/api/v1/ee/tokens", creds{cookie: sid, csrf: true}, body)
		var tok TokenCreated
		if code != 201 || json.Unmarshal(b, &tok) != nil || tok.Expires == nil || tok.Expires.After(time.Now().AddDate(1, 0, 1)) {
			t.Fatalf("%v: token without a bounded lifetime: %d %s", body["name"], code, b)
		}
	}
}

func TestSecureCookieByDefault(t *testing.T) {
	if !New(Config{}).cfg.SecureCookie {
		t.Fatal("session cookies must be Secure unless explicitly disabled for local HTTP")
	}
}

// Expired sessions, and tokens expired for more than 30 days, are deleted
// instead of accumulating forever.
func TestPurgeExpired(t *testing.T) {
	x := setup(t)
	usr, err := x.u.Upsert("sub-p", "p@example.com", "P", "viewer")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	x.u.db.Exec(`INSERT INTO ee_sessions(id_hash, user_id, created, expires) VALUES('old', ?, ?, ?)`, usr.ID, ts(now.Add(-2*time.Hour)), ts(now.Add(-time.Hour)))
	x.u.db.Exec(`INSERT INTO ee_tokens(id, user_id, name, token_hash, role, created, expires) VALUES('t_old', ?, 'old', 'h1', 'viewer', ?, ?)`, usr.ID, ts(now.AddDate(0, -3, 0)), ts(now.AddDate(0, -2, 0)))
	x.u.db.Exec(`INSERT INTO ee_tokens(id, user_id, name, token_hash, role, created, expires) VALUES('t_recent', ?, 'recent', 'h2', 'viewer', ?, ?)`, usr.ID, ts(now.AddDate(0, 0, -10)), ts(now.AddDate(0, 0, -1)))
	sid, err := x.u.NewSession(usr.ID)
	if err != nil {
		t.Fatal(err)
	}
	count := func(q string) (n int) { x.u.db.QueryRow(q).Scan(&n); return }
	if n := count(`SELECT COUNT(*) FROM ee_sessions WHERE id_hash = 'old'`); n != 0 {
		t.Error("expired session kept")
	}
	if n := count(`SELECT COUNT(*) FROM ee_sessions WHERE id_hash = '` + hash(sid) + `'`); n != 1 {
		t.Error("new session missing")
	}
	if n := count(`SELECT COUNT(*) FROM ee_tokens WHERE id = 't_old'`); n != 0 {
		t.Error("token expired two months ago kept")
	}
	if n := count(`SELECT COUNT(*) FROM ee_tokens WHERE id = 't_recent'`); n != 1 {
		t.Error("recently expired token removed (it stays listed for 30 days)")
	}
}
