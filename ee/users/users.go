// Package users adds user accounts, browser sessions, roles and personal API
// tokens to the Rewrap server. Accounts are created by single sign-on
// (ee/sso); roles are viewer, operator and admin.
//
// SPDX-License-Identifier: AGPL-3.0-only (see ee/LICENSE).
package users

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/server"
	"github.com/miteshpant/rewrap/server/api"
)

// Cookie and header names.
const (
	CookieName = "rewrap_session"
	CSRFHeader = "X-Rewrap-CSRF"
)

// Config tunes sessions.
type Config struct {
	SessionTTL time.Duration // default 12h
	// InsecureCookie drops the Secure flag from session cookies. Only for
	// local testing over plain HTTP; never in production.
	InsecureCookie bool
	SecureCookie   bool // set by New: !InsecureCookie
}

// Token lifetimes: tokens without an expiry get the default, and no token
// lives longer than the maximum.
const (
	DefaultTokenDays = 90
	MaxTokenDays     = 365
)

// Users is a server extension.
type Users struct {
	cfg Config
	s   *server.Server
	db  *server.DB
}

// User is an account.
type User struct {
	ID         string     `json:"id"`
	Subject    string     `json:"subject"`
	Email      string     `json:"email"`
	Name       string     `json:"name"`
	Role       string     `json:"role"`
	RoleLocked bool       `json:"role_locked"`
	Disabled   bool       `json:"disabled"`
	Created    time.Time  `json:"created"`
	LastLogin  *time.Time `json:"last_login,omitempty"`
}

// Token is a personal API token (without its secret).
type Token struct {
	ID       string     `json:"id"`
	Name     string     `json:"name"`
	Role     string     `json:"role"`
	Created  time.Time  `json:"created"`
	LastUsed *time.Time `json:"last_used,omitempty"`
	Expires  *time.Time `json:"expires,omitempty"`
}

// TokenCreated includes the secret, shown once.
type TokenCreated struct {
	Token
	Secret string `json:"token"`
}

// New returns the extension.
func New(cfg Config) *Users {
	if cfg.SessionTTL == 0 {
		cfg.SessionTTL = 12 * time.Hour
	}
	cfg.SecureCookie = !cfg.InsecureCookie
	return &Users{cfg: cfg}
}

// Name implements server.Extension.
func (u *Users) Name() string { return "users" }

const schema = `
CREATE TABLE IF NOT EXISTS ee_users (
  id TEXT PRIMARY KEY, subject TEXT UNIQUE NOT NULL, email TEXT, name TEXT, role TEXT NOT NULL,
  role_locked INTEGER NOT NULL DEFAULT 0, disabled INTEGER NOT NULL DEFAULT 0, created TEXT NOT NULL, last_login TEXT);
CREATE TABLE IF NOT EXISTS ee_sessions (id_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, created TEXT NOT NULL, expires TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS ee_tokens (
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL, name TEXT NOT NULL, token_hash TEXT UNIQUE NOT NULL, role TEXT NOT NULL,
  created TEXT NOT NULL, last_used TEXT, expires TEXT);
`

// Register implements server.Extension.
func (u *Users) Register(s *server.Server) error {
	u.s, u.db = s, s.DB()
	if err := u.db.ExecSchema(schema); err != nil {
		return err
	}
	s.AddAuthenticator(u.authenticate)
	s.Route("GET /api/v1/ee/users", api.RoleAdmin, u.listUsers)
	s.Route("PATCH /api/v1/ee/users/{id}", api.RoleAdmin, u.patchUser)
	s.Route("GET /api/v1/ee/tokens", api.RoleViewer, u.listTokens)
	s.Route("POST /api/v1/ee/tokens", api.RoleViewer, u.createToken)
	s.Route("DELETE /api/v1/ee/tokens/{id}", api.RoleViewer, u.revokeToken)
	s.Handle("POST /auth/logout", http.HandlerFunc(u.logout))
	return nil
}

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func parse(s sql.NullString) *time.Time {
	if !s.Valid || s.String == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339Nano, s.String)
	if err != nil {
		return nil
	}
	return &t
}

func random(prefix string) string {
	b := make([]byte, 32)
	rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

func hash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// ValidRole reports whether r is a user role.
func ValidRole(r string) bool { return api.RoleRank(r) > 0 }

// ---------------------------------------------------------------- accounts

const userCols = `id, subject, COALESCE(email,''), COALESCE(name,''), role, role_locked, disabled, created, last_login`

func scanUser(row interface{ Scan(...any) error }) (User, error) {
	var x User
	var created string
	var last sql.NullString
	err := row.Scan(&x.ID, &x.Subject, &x.Email, &x.Name, &x.Role, &x.RoleLocked, &x.Disabled, &created, &last)
	x.Created, _ = time.Parse(time.RFC3339Nano, created)
	x.LastLogin = parse(last)
	return x, err
}

// SecureCookies reports whether cookies get the Secure flag.
func (u *Users) SecureCookies() bool { return u.cfg.SecureCookie }

// Deprovision disables the user with this identity-provider subject and
// deletes their sessions and API tokens: used when the identity provider no
// longer grants a role. Returns whether a user was found.
func (u *Users) Deprovision(subject, reason string) (bool, error) {
	var id string
	err := u.db.QueryRow(`SELECT id FROM ee_users WHERE subject = ?`, subject).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, q := range []string{`UPDATE ee_users SET disabled = 1 WHERE id = ?`, `DELETE FROM ee_sessions WHERE user_id = ?`, `DELETE FROM ee_tokens WHERE user_id = ?`} {
		if _, err := u.db.Exec(q, id); err != nil {
			return true, err
		}
	}
	u.s.Audit("identity provider", "user.deprovision", id, reason)
	return true, nil
}

// Upsert creates or updates the account for an SSO subject. The role from
// SSO is applied unless an admin locked the account's role.
func (u *Users) Upsert(subject, email, name, role string) (User, error) {
	if !ValidRole(role) {
		return User{}, fmt.Errorf("users: invalid role %q", role)
	}
	now := ts(time.Now())
	existing, err := scanUser(u.db.QueryRow(`SELECT `+userCols+` FROM ee_users WHERE subject = ?`, subject))
	switch {
	case errors.Is(err, sql.ErrNoRows):
		id := random("usr_")[:28]
		_, err = u.db.Exec(`INSERT INTO ee_users(id, subject, email, name, role, created, last_login) VALUES(?,?,?,?,?,?,?)`,
			id, subject, email, name, role, now, now)
		if err != nil {
			return User{}, err
		}
		u.s.Audit(email+" <"+id+">", "user.create", id, "role="+role)
		return u.user(id)
	case err != nil:
		return User{}, err
	}
	if existing.RoleLocked {
		role = existing.Role
	}
	if _, err := u.db.Exec(`UPDATE ee_users SET email = ?, name = ?, role = ?, last_login = ? WHERE id = ?`, email, name, role, now, existing.ID); err != nil {
		return User{}, err
	}
	return u.user(existing.ID)
}

func (u *Users) user(id string) (User, error) {
	return scanUser(u.db.QueryRow(`SELECT `+userCols+` FROM ee_users WHERE id = ?`, id))
}

// purge deletes expired sessions, and API tokens that expired more than 30
// days ago (they stay listed for a while so their owners see why they
// stopped working). Timestamps are compared after parsing, because
// RFC 3339 strings with fractional seconds do not sort as text.
func (u *Users) purge(now time.Time) {
	del := func(sel, delq string, cutoff time.Time) {
		rows, err := u.db.Query(sel)
		if err != nil {
			return
		}
		var stale []string
		for rows.Next() {
			var key string
			var exp sql.NullString
			if rows.Scan(&key, &exp) == nil {
				if e := parse(exp); e != nil && e.Before(cutoff) {
					stale = append(stale, key)
				}
			}
		}
		rows.Close()
		for _, k := range stale {
			u.db.Exec(delq, k)
		}
	}
	del(`SELECT id_hash, expires FROM ee_sessions`, `DELETE FROM ee_sessions WHERE id_hash = ?`, now)
	del(`SELECT id, expires FROM ee_tokens WHERE expires IS NOT NULL`, `DELETE FROM ee_tokens WHERE id = ?`, now.AddDate(0, 0, -30))
}

// NewSession starts a browser session and returns the cookie value. It
// also clears out expired sessions and long-expired tokens.
func (u *Users) NewSession(userID string) (string, error) {
	sid := random("rws_")
	now := time.Now()
	u.purge(now)
	_, err := u.db.Exec(`INSERT INTO ee_sessions(id_hash, user_id, created, expires) VALUES(?,?,?,?)`,
		hash(sid), userID, ts(now), ts(now.Add(u.cfg.SessionTTL)))
	return sid, err
}

// SetCookie writes the session cookie.
func (u *Users) SetCookie(w http.ResponseWriter, sid string) {
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: sid, Path: "/", HttpOnly: true, Secure: u.cfg.SecureCookie,
		SameSite: http.SameSiteLaxMode, MaxAge: int(u.cfg.SessionTTL.Seconds())})
}

func principalOf(x User) *api.Principal {
	name := x.Name
	if name == "" {
		name = x.Email
	}
	return &api.Principal{ID: x.ID, Name: name, Email: x.Email, Role: x.Role}
}

func (u *Users) authenticate(r *http.Request) (*api.Principal, error) {
	if tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok && strings.HasPrefix(tok, "rwp_") {
		return u.tokenAuth(strings.TrimSpace(tok))
	}
	c, err := r.Cookie(CookieName)
	if err != nil || c.Value == "" {
		return nil, nil
	}
	var userID, expires string
	err = u.db.QueryRow(`SELECT user_id, expires FROM ee_sessions WHERE id_hash = ?`, hash(c.Value)).Scan(&userID, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	if exp, _ := time.Parse(time.RFC3339Nano, expires); time.Now().After(exp) {
		return nil, nil
	}
	x, err := u.user(userID)
	if err != nil || x.Disabled {
		return nil, nil
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
	default:
		if r.Header.Get(CSRFHeader) == "" {
			return nil, fmt.Errorf("%w: missing %s header", server.ErrForbidden, CSRFHeader)
		}
	}
	return principalOf(x), nil
}

func (u *Users) tokenAuth(tok string) (*api.Principal, error) {
	var id, userID, name, role string
	var expires sql.NullString
	err := u.db.QueryRow(`SELECT id, user_id, name, role, expires FROM ee_tokens WHERE token_hash = ?`, hash(tok)).Scan(&id, &userID, &name, &role, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	if e := parse(expires); e != nil && time.Now().After(*e) {
		return nil, nil
	}
	x, err := u.user(userID)
	if err != nil || x.Disabled {
		return nil, nil
	}
	if api.RoleRank(x.Role) < api.RoleRank(role) {
		role = x.Role // a demoted owner demotes their tokens
	}
	u.db.Exec(`UPDATE ee_tokens SET last_used = ? WHERE id = ?`, ts(time.Now()), id)
	p := principalOf(x)
	p.Role = role
	p.Name += " (token " + name + ")"
	return p, nil
}

func (u *Users) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(CookieName); err == nil {
		var userID string
		if u.db.QueryRow(`SELECT user_id FROM ee_sessions WHERE id_hash = ?`, hash(c.Value)).Scan(&userID) == nil {
			u.db.Exec(`DELETE FROM ee_sessions WHERE id_hash = ?`, hash(c.Value))
			u.s.Audit(userID, "auth.logout", userID, "")
		}
	}
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: u.cfg.SecureCookie})
	server.WriteJSON(w, 200, map[string]string{"status": "signed out"})
}

// ---------------------------------------------------------------- handlers

func (u *Users) listUsers(w http.ResponseWriter, _ *http.Request, _ *api.Principal) {
	rows, err := u.db.Query(`SELECT ` + userCols + ` FROM ee_users ORDER BY email`)
	if err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	defer rows.Close()
	out := []User{}
	for rows.Next() {
		x, err := scanUser(rows)
		if err != nil {
			server.WriteError(w, 500, err.Error())
			return
		}
		out = append(out, x)
	}
	server.WriteJSON(w, 200, out)
}

func (u *Users) patchUser(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	var in struct {
		Role       *string `json:"role"`
		Disabled   *bool   `json:"disabled"`
		RoleLocked *bool   `json:"role_locked"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in); err != nil {
		server.WriteError(w, 400, "bad request")
		return
	}
	id := r.PathValue("id")
	x, err := u.user(id)
	if errors.Is(err, sql.ErrNoRows) {
		server.WriteError(w, 404, "no such user")
		return
	}
	var changes []string
	if in.Role != nil {
		if !ValidRole(*in.Role) {
			server.WriteError(w, 400, "role must be viewer, operator or admin")
			return
		}
		x.Role, x.RoleLocked = *in.Role, true // an admin's choice wins over SSO
		changes = append(changes, "role="+x.Role)
	}
	if in.RoleLocked != nil {
		x.RoleLocked = *in.RoleLocked
		changes = append(changes, fmt.Sprintf("role_locked=%v", x.RoleLocked))
	}
	if in.Disabled != nil {
		x.Disabled = *in.Disabled
		changes = append(changes, fmt.Sprintf("disabled=%v", x.Disabled))
		if x.Disabled {
			u.db.Exec(`DELETE FROM ee_sessions WHERE user_id = ?`, id)
		}
	}
	if _, err := u.db.Exec(`UPDATE ee_users SET role = ?, role_locked = ?, disabled = ? WHERE id = ?`, x.Role, x.RoleLocked, x.Disabled, id); err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	u.s.Audit(api.Actor(p), "user.update", id, strings.Join(changes, " "))
	server.WriteJSON(w, 200, x)
}

func (u *Users) requireUser(w http.ResponseWriter, p *api.Principal) bool {
	if _, err := u.user(p.ID); err != nil {
		server.WriteError(w, 400, "personal tokens belong to user accounts; sign in with SSO")
		return false
	}
	return true
}

func (u *Users) listTokens(w http.ResponseWriter, _ *http.Request, p *api.Principal) {
	out := []Token{}
	rows, err := u.db.Query(`SELECT id, name, role, created, last_used, expires FROM ee_tokens WHERE user_id = ? ORDER BY created`, p.ID)
	if err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	defer rows.Close()
	for rows.Next() {
		var t Token
		var created string
		var last, exp sql.NullString
		rows.Scan(&t.ID, &t.Name, &t.Role, &created, &last, &exp)
		t.Created, _ = time.Parse(time.RFC3339Nano, created)
		t.LastUsed, t.Expires = parse(last), parse(exp)
		out = append(out, t)
	}
	server.WriteJSON(w, 200, out)
}

func (u *Users) createToken(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	if !u.requireUser(w, p) {
		return
	}
	var in struct {
		Name        string `json:"name"`
		Role        string `json:"role"`
		ExpiresDays int    `json:"expires_days"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in); err != nil || strings.TrimSpace(in.Name) == "" {
		server.WriteError(w, 400, "name is required")
		return
	}
	if in.Role == "" {
		in.Role = api.RoleViewer
	}
	owner, _ := u.user(p.ID)
	if !ValidRole(in.Role) || api.RoleRank(in.Role) > api.RoleRank(owner.Role) {
		server.WriteError(w, 400, "role must be a valid role no higher than your own")
		return
	}
	t := TokenCreated{Token: Token{ID: random("tok_")[:24], Name: strings.TrimSpace(in.Name), Role: in.Role, Created: time.Now().UTC()}, Secret: random("rwp_")}
	days := in.ExpiresDays
	if days <= 0 {
		days = DefaultTokenDays
	}
	days = min(days, MaxTokenDays)
	e := time.Now().Add(time.Duration(days) * 24 * time.Hour).UTC()
	t.Expires = &e
	exp := ts(e)
	_, err := u.db.Exec(`INSERT INTO ee_tokens(id, user_id, name, token_hash, role, created, expires) VALUES(?,?,?,?,?,?,?)`,
		t.ID, p.ID, t.Name, hash(t.Secret), t.Role, ts(t.Created), exp)
	if err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	u.s.Audit(api.Actor(p), "token.create", t.ID, t.Name+" role="+t.Role)
	server.WriteJSON(w, 201, t)
}

func (u *Users) revokeToken(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	res, err := u.db.Exec(`DELETE FROM ee_tokens WHERE id = ? AND user_id = ?`, r.PathValue("id"), p.ID)
	if err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		server.WriteError(w, 404, "no such token")
		return
	}
	u.s.Audit(api.Actor(p), "token.revoke", r.PathValue("id"), "")
	server.WriteJSON(w, 200, map[string]string{"status": "revoked"})
}
