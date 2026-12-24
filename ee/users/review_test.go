package users

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/server"
	"github.com/miteshpant/rewrap/server/api"
	"github.com/miteshpant/rewrap/server/servertest"
)

// Review SRV-8: with single sign-on and no SCIM, nothing tells the server
// someone left. With token_sign_in_days set, their API tokens stop working
// once they have not signed in for that long, and work again when they do.
func TestTokensNeedARecentSignIn(t *testing.T) {
	db, key := servertest.DB(t)
	s, err := server.New(server.Config{DBPath: db, AuditKeyFile: key, AdminToken: admin})
	if err != nil {
		t.Fatal(err)
	}
	u := New(Config{SessionTTL: time.Hour, TokenSignInDays: 30})
	if err := s.Use(u); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(func() { srv.Close(); s.Close() })
	x := &h{t, s, u, srv}
	who, sid := x.login("iss|leaver", "leaver@example.com", api.RoleOperator)
	_, b := x.do("POST", "/api/v1/ee/tokens", creds{cookie: sid, csrf: true}, map[string]string{"name": "ci", "role": "viewer"})
	var tok TokenCreated
	json.Unmarshal(b, &tok)
	if code, _ := x.do("GET", "/api/v1/me", creds{bearer: tok.Secret}, nil); code != 200 {
		t.Fatalf("fresh token: %d", code)
	}
	// They left 31 days ago and never signed in since.
	s.DB().Exec(`UPDATE ee_users SET last_login = ? WHERE id = ?`, time.Now().Add(-31*24*time.Hour).UTC().Format(time.RFC3339Nano), who.ID)
	if code, _ := x.do("GET", "/api/v1/me", creds{bearer: tok.Secret}, nil); code != 401 {
		t.Fatalf("token of someone who has not signed in for 31 days: %d, want 401", code)
	}
	// Signing in again brings the token back.
	x.login("iss|leaver", "leaver@example.com", api.RoleOperator)
	if code, _ := x.do("GET", "/api/v1/me", creds{bearer: tok.Secret}, nil); code != 200 {
		t.Fatalf("after signing in again: %d", code)
	}
	// Without the setting, tokens work until they expire, as before.
	x.u.cfg.TokenSignInDays = 0
	s.DB().Exec(`UPDATE ee_users SET last_login = ? WHERE id = ?`, time.Now().Add(-300*24*time.Hour).UTC().Format(time.RFC3339Nano), who.ID)
	if code, _ := x.do("GET", "/api/v1/me", creds{bearer: tok.Secret}, nil); code != 200 {
		t.Fatalf("default: %d", code)
	}
}
