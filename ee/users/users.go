// Package users adds user accounts, browser sessions, roles and personal API
// tokens to the Rewrap server. Accounts are created by single sign-on
// (ee/sso); roles are viewer, operator and admin.
//
// SPDX-License-Identifier: FSL-1.1-ALv2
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
	// TokenSignInDays, when above 0, stops a person's API tokens working
	// once they have not signed in for that many days. Without SCIM nothing
	// tells the server that someone left: their account stays, and so do
	// their tokens until they expire. Accounts SCIM manages are exempt
	// (deprovisioning ends their tokens at once).
	TokenSignInDays int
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
	// Scope limits the person to some applications; nil is the whole
	// organization.
	Scope *api.Scope `json:"scope,omitempty"`
	// ManagedBy is "scim" for accounts an identity provider provisions:
	// their access then comes from its groups, not from sign-in claims.
	ManagedBy string `json:"managed_by,omitempty"`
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
	for _, m := range []string{`ALTER TABLE ee_users ADD COLUMN scope TEXT`, `ALTER TABLE ee_users ADD COLUMN managed_by TEXT NOT NULL DEFAULT ''`} {
		if err := u.db.ExecSchema(m); err != nil && !strings.Contains(err.Error(), "duplicate column") {
			return err
		}
	}
	s.AddAuthenticator(u.authenticate)
	s.Route("GET /api/v1/ee/users", api.RoleAdmin, u.listUsers)
	s.Route("PATCH /api/v1/ee/users/{id}", api.RoleAdmin, u.patchUser)
	s.RouteScoped("GET /api/v1/ee/tokens", api.RoleViewer, u.listTokens)
	s.RouteScoped("POST /api/v1/ee/tokens", api.RoleViewer, u.createToken)
	s.RouteScoped("DELETE /api/v1/ee/tokens/{id}", api.RoleViewer, u.revokeToken)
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

const userCols = `id, subject, COALESCE(email,''), COALESCE(name,''), role, role_locked, disabled, created, last_login, COALESCE(scope,''), COALESCE(managed_by,'')`

func scanUser(row interface{ Scan(...any) error }) (User, error) {
	var x User
	var created, scope string
	var last sql.NullString
	err := row.Scan(&x.ID, &x.Subject, &x.Email, &x.Name, &x.Role, &x.RoleLocked, &x.Disabled, &created, &last, &scope, &x.ManagedBy)
	x.Created, _ = time.Parse(time.RFC3339Nano, created)
	x.LastLogin = parse(last)
	if scope != "" {
		x.Scope = &api.Scope{}
		if json.Unmarshal([]byte(scope), x.Scope) != nil {
			// Unreadable: an empty scope grants nothing, never everything.
			x.Scope = &api.Scope{}
		}
	}
	return x, err
}

// scopeText stores a scope (empty: the whole organization).
func scopeText(sc *api.Scope) any {
	if sc == nil {
		return nil
	}
	b, _ := json.Marshal(sc)
	return string(b)
}

// CheckAccess validates a role and scope together: a scoped person is at
// most an operator.
func CheckAccess(role string, sc *api.Scope) error {
	if !ValidRole(role) {
		return fmt.Errorf("role must be viewer, operator or admin")
	}
	if sc != nil && api.RoleRank(role) > api.RoleRank(api.MaxScopedRole) {
		return fmt.Errorf("a person limited to some applications can be at most %s: administering the server covers the whole organization", api.MaxScopedRole)
	}
	return nil
}

// SecureCookies reports whether cookies get the Secure flag.
func (u *Users) SecureCookies() bool { return u.cfg.SecureCookie }

// Deprovision disables the user with this identity-provider subject and
// deletes their sessions and API tokens: used when the identity provider no
// longer grants a role. Returns whether a user was found.
func (u *Users) Deprovision(subject, reason string) (bool, error) {
	var id string
	// A SCIM-provisioned account's access is decided by SCIM, not by the
	// claims of one sign-in.
	err := u.db.QueryRow(`SELECT id FROM ee_users WHERE subject = ? AND managed_by != 'scim'`, subject).Scan(&id)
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

// Upsert creates or updates the account for an SSO subject, with access to
// the whole organization.
func (u *Users) Upsert(subject, email, name, role string) (User, error) {
	return u.UpsertAccess(subject, email, name, role, nil)
}

// UpsertAccess creates or updates the account for an SSO subject. The role
// and scope from SSO apply unless an admin locked the account's access, or
// the account is provisioned by SCIM (whose groups decide). An account
// SCIM provisioned with the same email is linked to the subject on its
// first sign-in.
func (u *Users) UpsertAccess(subject, email, name, role string, sc *api.Scope) (User, error) {
	if err := CheckAccess(role, sc); err != nil {
		return User{}, fmt.Errorf("users: %w", err)
	}
	now := ts(time.Now())
	existing, err := scanUser(u.db.QueryRow(`SELECT `+userCols+` FROM ee_users WHERE subject = ?`, subject))
	if errors.Is(err, sql.ErrNoRows) && email != "" {
		// A provisioned account waiting for its first sign-in.
		linked, lerr := scanUser(u.db.QueryRow(`SELECT `+userCols+` FROM ee_users WHERE managed_by = 'scim' AND subject LIKE 'scim:%' AND LOWER(email) = LOWER(?)`, email))
		if lerr == nil {
			if _, err := u.db.Exec(`UPDATE ee_users SET subject = ? WHERE id = ?`, subject, linked.ID); err != nil {
				return User{}, err
			}
			u.s.Audit(email+" <"+linked.ID+">", "user.link", linked.ID, "signed in with single sign-on")
			existing, err = linked, nil
		}
	}
	switch {
	case errors.Is(err, sql.ErrNoRows):
		id := random("usr_")[:28]
		_, err = u.db.Exec(`INSERT INTO ee_users(id, subject, email, name, role, created, last_login, scope) VALUES(?,?,?,?,?,?,?,?)`,
			id, subject, email, name, role, now, now, scopeText(sc))
		if err != nil {
			return User{}, err
		}
		u.s.Audit(email+" <"+id+">", "user.create", id, "role="+role+accessNote(sc))
		return u.user(id)
	case err != nil:
		return User{}, err
	}
	if existing.ManagedBy == "scim" {
		if _, err := u.db.Exec(`UPDATE ee_users SET last_login = ? WHERE id = ?`, now, existing.ID); err != nil {
			return User{}, err
		}
		return u.user(existing.ID)
	}
	scope := scopeText(sc)
	if existing.RoleLocked {
		role, scope = existing.Role, scopeText(existing.Scope)
	}
	if _, err := u.db.Exec(`UPDATE ee_users SET email = ?, name = ?, role = ?, scope = ?, last_login = ? WHERE id = ?`, email, name, role, scope, now, existing.ID); err != nil {
		return User{}, err
	}
	return u.user(existing.ID)
}

func accessNote(sc *api.Scope) string {
	if sc == nil {
		return ""
	}
	return fmt.Sprintf(" systems=%v business_units=%v", sc.Systems, sc.BusinessUnits)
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
	p := &api.Principal{ID: x.ID, Name: name, Email: x.Email, Role: x.Role, Scope: x.Scope}
	if p.Scope != nil && api.RoleRank(p.Role) > api.RoleRank(api.MaxScopedRole) {
		p.Role = api.MaxScopedRole
	}
	return p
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
	if d := u.cfg.TokenSignInDays; d > 0 && x.ManagedBy != "scim" {
		if x.LastLogin == nil || time.Since(*x.LastLogin) > time.Duration(d)*24*time.Hour {
			return nil, nil // the owner may have left: they must sign in again
		}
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
		Role       *string         `json:"role"`
		Disabled   *bool           `json:"disabled"`
		RoleLocked *bool           `json:"role_locked"`
		Scope      json.RawMessage `json:"scope"` // {"systems": [...], "business_units": [...]}, or null for the whole organization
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
	if len(in.Scope) > 0 {
		if string(in.Scope) == "null" {
			x.Scope = nil
			changes = append(changes, "scope=organization")
		} else {
			var sc api.Scope
			if err := json.Unmarshal(in.Scope, &sc); err != nil {
				server.WriteError(w, 400, "scope must be {\"systems\": [...], \"business_units\": [...]} or null")
				return
			}
			x.Scope = &sc
			changes = append(changes, "scope="+strings.TrimPrefix(accessNote(&sc), " "))
		}
		x.RoleLocked = true // an admin's choice wins over SSO
	}
	if x.ManagedBy == "scim" && (in.Role != nil || len(in.Scope) > 0) {
		server.WriteError(w, 409, "this account's access comes from your identity provider's groups (SCIM): change it there")
		return
	}
	if err := CheckAccess(x.Role, x.Scope); err != nil {
		server.WriteError(w, 400, err.Error())
		return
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
	if _, err := u.db.Exec(`UPDATE ee_users SET role = ?, role_locked = ?, disabled = ?, scope = ? WHERE id = ?`, x.Role, x.RoleLocked, x.Disabled, scopeText(x.Scope), id); err != nil {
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

// ErrProvisioned is returned when SCIM already provisions an account with
// the email being provisioned.
var ErrProvisioned = errors.New("users: an account with this email is already provisioned")

// Managed reports whether the account that signs in as subject (or, before
// its first sign-in, the provisioned account with this email) is
// provisioned by SCIM, so SCIM, not the sign-in's claims, decides its access.
func (u *Users) Managed(subject, email string) bool {
	var n int
	u.db.QueryRow(`SELECT COUNT(*) FROM ee_users WHERE managed_by = 'scim' AND (subject = ? OR (subject LIKE 'scim:%' AND LOWER(email) = LOWER(?) AND ? != ''))`, subject, email, email).Scan(&n)
	return n > 0
}

// CreateManaged creates an account an identity provider provisions (SCIM).
// It starts without access until SetAccess grants some. An account the
// person already has from single sign-on is taken over instead, so SCIM's
// deprovisioning reaches it; it is disabled until SCIM grants access.
func (u *Users) CreateManaged(subject, email, name string) (User, error) {
	if email != "" {
		existing, err := scanUser(u.db.QueryRow(`SELECT `+userCols+` FROM ee_users WHERE LOWER(email) = LOWER(?) ORDER BY created LIMIT 1`, email))
		switch {
		case err == nil && existing.ManagedBy == "scim":
			return User{}, ErrProvisioned
		case err == nil:
			if _, err := u.db.Exec(`UPDATE ee_users SET managed_by = 'scim', name = ?, disabled = 1, role_locked = 0 WHERE id = ?`, name, existing.ID); err != nil {
				return User{}, err
			}
			u.db.Exec(`DELETE FROM ee_sessions WHERE user_id = ?`, existing.ID)
			u.db.Exec(`DELETE FROM ee_tokens WHERE user_id = ?`, existing.ID)
			u.s.Audit("SCIM", "user.adopt", existing.ID, email+": existing single sign-on account now provisioned by SCIM")
			return u.user(existing.ID)
		case !errors.Is(err, sql.ErrNoRows):
			return User{}, err
		}
	}
	id := random("usr_")[:28]
	_, err := u.db.Exec(`INSERT INTO ee_users(id, subject, email, name, role, disabled, created, managed_by) VALUES(?,?,?,?,?,1,?,'scim')`,
		id, subject, email, name, api.RoleViewer, ts(time.Now()))
	if err != nil {
		return User{}, err
	}
	u.s.Audit("SCIM", "user.create", id, email)
	return u.user(id)
}

// UpdateManaged changes a provisioned account's email and name.
func (u *Users) UpdateManaged(id, email, name string) error {
	_, err := u.db.Exec(`UPDATE ee_users SET email = ?, name = ? WHERE id = ? AND managed_by = 'scim'`, email, name, id)
	return err
}

// SetAccess sets a provisioned account's role and scope; an empty role, or
// enabled false, disables it and ends its sessions and API tokens.
func (u *Users) SetAccess(id, role string, sc *api.Scope, enabled bool, reason string) error {
	x, err := u.user(id)
	if err != nil {
		return err
	}
	disabled := !enabled || role == ""
	if role == "" {
		role, sc = x.Role, x.Scope
	} else if err := CheckAccess(role, sc); err != nil {
		return err
	}
	if _, err := u.db.Exec(`UPDATE ee_users SET role = ?, scope = ?, disabled = ? WHERE id = ?`, role, scopeText(sc), disabled, id); err != nil {
		return err
	}
	if disabled {
		u.db.Exec(`DELETE FROM ee_sessions WHERE user_id = ?`, id)
		u.db.Exec(`DELETE FROM ee_tokens WHERE user_id = ?`, id)
	}
	if x.Role != role || x.Disabled != disabled || scopeText(x.Scope) != scopeText(sc) {
		detail := fmt.Sprintf("role=%s disabled=%v%s (%s)", role, disabled, accessNote(sc), reason)
		u.s.Audit("SCIM", "user.access", id, detail)
	}
	return nil
}
