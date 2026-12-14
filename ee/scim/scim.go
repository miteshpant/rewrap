// Package scim lets an identity provider (Okta, Microsoft Entra ID,
// OneLogin, JumpCloud and others) create, update and remove Rewrap
// accounts with SCIM 2.0 (RFC 7643 and 7644). Group memberships decide
// each person's role and scope through the same grants single sign-on uses
// (ee/access); removing someone from every granted group, deactivating or
// deleting them takes their access away at once, sessions and API tokens
// included.
//
// SPDX-License-Identifier: FSL-1.1-ALv2
package scim

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/ee/access"
	"github.com/miteshpant/rewrap/ee/users"
	"github.com/miteshpant/rewrap/server"
)

// Config configures provisioning.
type Config struct {
	// TokenEnv names the environment variable holding the bearer token the
	// identity provider sends. Default REWRAP_SCIM_TOKEN.
	TokenEnv string `json:"token_env,omitempty"`
}

// SCIM is a server extension.
type SCIM struct {
	cfg      Config
	token    string
	users    *users.Users
	s        *server.Server
	db       *server.DB
	orgRoles map[string]string
	grants   []access.Grant
	now      func() time.Time
}

// New returns the extension. orgRoles and grants are the group mappings
// (single sign-on's role_map, and the access grants).
func New(cfg Config, u *users.Users, orgRoles map[string]string, grants []access.Grant) *SCIM {
	if cfg.TokenEnv == "" {
		cfg.TokenEnv = "REWRAP_SCIM_TOKEN"
	}
	return &SCIM{cfg: cfg, users: u, orgRoles: orgRoles, grants: grants, now: time.Now}
}

// Name implements server.Extension.
func (*SCIM) Name() string { return "scim" }

const schema = `
CREATE TABLE IF NOT EXISTS ee_scim_users (
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL, user_name TEXT UNIQUE NOT NULL, external_id TEXT, active INTEGER NOT NULL DEFAULT 1,
  display_name TEXT, given_name TEXT, family_name TEXT, email TEXT, created TEXT NOT NULL, modified TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS ee_scim_groups (
  id TEXT PRIMARY KEY, display_name TEXT UNIQUE NOT NULL, external_id TEXT, created TEXT NOT NULL, modified TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS ee_scim_members (group_id TEXT NOT NULL, user_id TEXT NOT NULL, PRIMARY KEY (group_id, user_id));
`

// Register implements server.Extension.
func (x *SCIM) Register(s *server.Server) error {
	x.token = os.Getenv(x.cfg.TokenEnv)
	if len(x.token) < 32 {
		return fmt.Errorf("scim: set %s to a random token of at least 32 characters (for example: openssl rand -hex 32)", x.cfg.TokenEnv)
	}
	if err := access.Validate(x.grants); err != nil {
		return fmt.Errorf("scim: %w", err)
	}
	x.s, x.db = s, s.DB()
	if err := x.db.ExecSchema(schema); err != nil {
		return err
	}
	h := func(f func(http.ResponseWriter, *http.Request)) http.Handler { return x.auth(f) }
	s.Handle("GET /scim/v2/ServiceProviderConfig", h(x.serviceProviderConfig))
	s.Handle("GET /scim/v2/ResourceTypes", h(x.resourceTypes))
	s.Handle("GET /scim/v2/Schemas", h(x.schemas))
	s.Handle("GET /scim/v2/Users", h(x.listUsers))
	s.Handle("POST /scim/v2/Users", h(x.createUser))
	s.Handle("GET /scim/v2/Users/{id}", h(x.getUser))
	s.Handle("PUT /scim/v2/Users/{id}", h(x.putUser))
	s.Handle("PATCH /scim/v2/Users/{id}", h(x.patchUser))
	s.Handle("DELETE /scim/v2/Users/{id}", h(x.deleteUser))
	s.Handle("GET /scim/v2/Groups", h(x.listGroups))
	s.Handle("POST /scim/v2/Groups", h(x.createGroup))
	s.Handle("GET /scim/v2/Groups/{id}", h(x.getGroup))
	s.Handle("PUT /scim/v2/Groups/{id}", h(x.putGroup))
	s.Handle("PATCH /scim/v2/Groups/{id}", h(x.patchGroup))
	s.Handle("DELETE /scim/v2/Groups/{id}", h(x.deleteGroup))
	return nil
}

// ---------------------------------------------------------------- protocol

const (
	schemaUser  = "urn:ietf:params:scim:schemas:core:2.0:User"
	schemaGroup = "urn:ietf:params:scim:schemas:core:2.0:Group"
	schemaList  = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	schemaError = "urn:ietf:params:scim:api:messages:2.0:Error"
	schemaPatch = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
)

func (x *SCIM) auth(f func(http.ResponseWriter, *http.Request)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || subtle.ConstantTimeCompare([]byte(strings.TrimSpace(tok)), []byte(x.token)) != 1 {
			fail(w, 401, "", "authentication required")
			return
		}
		f(w, r)
	})
}

func write(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/scim+json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, scimType, detail string) {
	e := map[string]any{"schemas": []string{schemaError}, "status": strconv.Itoa(code), "detail": detail}
	if scimType != "" {
		e["scimType"] = scimType
	}
	write(w, code, e)
}

func read(r *http.Request, v any) error {
	b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func (x *SCIM) ts() string { return x.now().UTC().Format(time.RFC3339) }

func newID() string {
	b := make([]byte, 16)
	if _, err := randRead(b); err != nil {
		panic(err)
	}
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// eqFilter parses the filters identity providers send: attr eq "value".
var eqFilter = regexp.MustCompile(`^\s*([A-Za-z.]+)\s+eq\s+"((?:[^"\\]|\\.)*)"\s*$`)

func page(r *http.Request) (start, count int) {
	start, count = 1, 100
	if v, err := strconv.Atoi(r.URL.Query().Get("startIndex")); err == nil && v > 0 {
		start = v
	}
	if v, err := strconv.Atoi(r.URL.Query().Get("count")); err == nil && v >= 0 {
		count = min(v, 1000)
	}
	return start, count
}

func list(w http.ResponseWriter, r *http.Request, all []any) {
	start, count := page(r)
	end := min(len(all), start-1+count)
	items := []any{}
	if start-1 < len(all) {
		items = all[start-1 : end]
	}
	write(w, 200, map[string]any{"schemas": []string{schemaList}, "totalResults": len(all), "startIndex": start, "itemsPerPage": len(items), "Resources": items})
}

func (x *SCIM) serviceProviderConfig(w http.ResponseWriter, _ *http.Request) {
	write(w, 200, map[string]any{
		"schemas":          []string{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"},
		"documentationUri": "https://miteshpant.github.io/rewrap/team-features/#provisioning-with-scim",
		"patch":            map[string]bool{"supported": true},
		"bulk":             map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
		"filter":           map[string]any{"supported": true, "maxResults": 1000},
		"changePassword":   map[string]bool{"supported": false},
		"sort":             map[string]bool{"supported": false},
		"etag":             map[string]bool{"supported": false},
		"authenticationSchemes": []map[string]any{{"type": "oauthbearertoken", "name": "Bearer token",
			"description": "The token set in the server's REWRAP_SCIM_TOKEN", "primary": true}},
	})
}

func (x *SCIM) resourceTypes(w http.ResponseWriter, r *http.Request) {
	list(w, r, []any{
		map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"}, "id": "User", "name": "User", "endpoint": "/Users", "schema": schemaUser},
		map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"}, "id": "Group", "name": "Group", "endpoint": "/Groups", "schema": schemaGroup},
	})
}

func (x *SCIM) schemas(w http.ResponseWriter, r *http.Request) {
	attr := func(name, typ string) map[string]any {
		return map[string]any{"name": name, "type": typ, "multiValued": false, "required": name == "userName" || name == "displayName", "mutability": "readWrite", "returned": "default"}
	}
	list(w, r, []any{
		map[string]any{"id": schemaUser, "name": "User", "attributes": []any{attr("userName", "string"), attr("displayName", "string"), attr("active", "boolean"), attr("externalId", "string")}},
		map[string]any{"id": schemaGroup, "name": "Group", "attributes": []any{attr("displayName", "string"), attr("externalId", "string")}},
	})
}

// ---------------------------------------------------------------- users

type name struct {
	Formatted  string `json:"formatted,omitempty"`
	GivenName  string `json:"givenName,omitempty"`
	FamilyName string `json:"familyName,omitempty"`
}

type email struct {
	Value   string `json:"value"`
	Type    string `json:"type,omitempty"`
	Primary bool   `json:"primary,omitempty"`
}

type userIn struct {
	UserName    string  `json:"userName"`
	ExternalID  string  `json:"externalId"`
	DisplayName string  `json:"displayName"`
	Name        name    `json:"name"`
	Emails      []email `json:"emails"`
	Active      *bool   `json:"active"`
}

type user struct {
	ID, UserID, UserName, ExternalID, DisplayName, Given, Family, Email string
	Active                                                              bool
	Created, Modified                                                   string
}

func (u userIn) email() string {
	for _, e := range u.Emails {
		if e.Primary {
			return e.Value
		}
	}
	if len(u.Emails) > 0 {
		return u.Emails[0].Value
	}
	if strings.Contains(u.UserName, "@") {
		return u.UserName
	}
	return ""
}

func (u userIn) display() string {
	switch {
	case u.DisplayName != "":
		return u.DisplayName
	case u.Name.Formatted != "":
		return u.Name.Formatted
	}
	return strings.TrimSpace(u.Name.GivenName + " " + u.Name.FamilyName)
}

const userCols = `id, user_id, user_name, COALESCE(external_id,''), COALESCE(display_name,''), COALESCE(given_name,''), COALESCE(family_name,''), COALESCE(email,''), active, created, modified`

func scanUser(row interface{ Scan(...any) error }) (user, error) {
	var u user
	err := row.Scan(&u.ID, &u.UserID, &u.UserName, &u.ExternalID, &u.DisplayName, &u.Given, &u.Family, &u.Email, &u.Active, &u.Created, &u.Modified)
	return u, err
}

func (x *SCIM) user(id string) (user, error) {
	return scanUser(x.db.QueryRow(`SELECT `+userCols+` FROM ee_scim_users WHERE id = ?`, id))
}

func (x *SCIM) userJSON(u user) map[string]any {
	out := map[string]any{
		"schemas": []string{schemaUser}, "id": u.ID, "userName": u.UserName, "active": u.Active,
		"name":   name{Formatted: u.DisplayName, GivenName: u.Given, FamilyName: u.Family},
		"meta":   map[string]any{"resourceType": "User", "created": u.Created, "lastModified": u.Modified, "location": "/scim/v2/Users/" + u.ID},
		"groups": x.groupsOf(u.ID),
	}
	if u.ExternalID != "" {
		out["externalId"] = u.ExternalID
	}
	if u.DisplayName != "" {
		out["displayName"] = u.DisplayName
	}
	if u.Email != "" {
		out["emails"] = []email{{Value: u.Email, Type: "work", Primary: true}}
	}
	return out
}

func (x *SCIM) groupsOf(userID string) []map[string]string {
	rows, err := x.db.Query(`SELECT g.id, g.display_name FROM ee_scim_members m JOIN ee_scim_groups g ON g.id = m.group_id WHERE m.user_id = ? ORDER BY g.display_name`, userID)
	out := []map[string]string{}
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id, n string
		if rows.Scan(&id, &n) == nil {
			out = append(out, map[string]string{"value": id, "display": n, "$ref": "/scim/v2/Groups/" + id})
		}
	}
	return out
}

func (x *SCIM) listUsers(w http.ResponseWriter, r *http.Request) {
	q, args := `SELECT `+userCols+` FROM ee_scim_users`, []any{}
	if f := r.URL.Query().Get("filter"); f != "" {
		m := eqFilter.FindStringSubmatch(f)
		if m == nil {
			fail(w, 400, "invalidFilter", "only attr eq \"value\" filters are supported")
			return
		}
		col := map[string]string{"username": "LOWER(user_name)", "externalid": "external_id", "id": "id", "emails.value": "LOWER(email)"}[strings.ToLower(m[1])]
		if col == "" {
			fail(w, 400, "invalidFilter", "unsupported filter attribute "+m[1])
			return
		}
		v := strings.ReplaceAll(m[2], `\"`, `"`)
		if strings.HasPrefix(col, "LOWER") {
			v = strings.ToLower(v) // userName is case-insensitive (RFC 7643 §4.1.1)
		}
		q, args = q+` WHERE `+col+` = ?`, append(args, v)
	}
	rows, err := x.db.Query(q+` ORDER BY created, id`, args...)
	if err != nil {
		fail(w, 500, "", err.Error())
		return
	}
	var all []any
	var us []user
	for rows.Next() {
		if u, err := scanUser(rows); err == nil {
			us = append(us, u)
		}
	}
	rows.Close()
	for _, u := range us {
		all = append(all, x.userJSON(u))
	}
	list(w, r, all)
}

func (x *SCIM) getUser(w http.ResponseWriter, r *http.Request) {
	u, err := x.user(r.PathValue("id"))
	if err != nil {
		fail(w, 404, "", "no such user")
		return
	}
	write(w, 200, x.userJSON(u))
}

func (x *SCIM) createUser(w http.ResponseWriter, r *http.Request) {
	var in userIn
	if err := read(r, &in); err != nil || strings.TrimSpace(in.UserName) == "" {
		fail(w, 400, "invalidValue", "userName is required")
		return
	}
	var n int
	x.db.QueryRow(`SELECT COUNT(*) FROM ee_scim_users WHERE LOWER(user_name) = LOWER(?)`, in.UserName).Scan(&n)
	if n > 0 {
		fail(w, 409, "uniqueness", "a user with this userName exists")
		return
	}
	id := newID()
	acct, err := x.users.CreateManaged("scim:"+id, in.email(), in.display())
	if errors.Is(err, users.ErrProvisioned) {
		fail(w, 409, "uniqueness", "a user with this email is already provisioned")
		return
	} else if err != nil {
		fail(w, 500, "", err.Error())
		return
	}
	active := in.Active == nil || *in.Active
	now := x.ts()
	_, err = x.db.Exec(`INSERT INTO ee_scim_users(id, user_id, user_name, external_id, active, display_name, given_name, family_name, email, created, modified) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		id, acct.ID, in.UserName, in.ExternalID, active, in.display(), in.Name.GivenName, in.Name.FamilyName, in.email(), now, now)
	if err != nil {
		fail(w, 500, "", err.Error())
		return
	}
	x.recompute(id, "provisioned")
	u, _ := x.user(id)
	write(w, 201, x.userJSON(u))
}

func (x *SCIM) putUser(w http.ResponseWriter, r *http.Request) {
	u, err := x.user(r.PathValue("id"))
	if err != nil {
		fail(w, 404, "", "no such user")
		return
	}
	var in userIn
	if err := read(r, &in); err != nil || strings.TrimSpace(in.UserName) == "" {
		fail(w, 400, "invalidValue", "userName is required")
		return
	}
	u.UserName, u.ExternalID, u.DisplayName, u.Given, u.Family, u.Email = in.UserName, in.ExternalID, in.display(), in.Name.GivenName, in.Name.FamilyName, in.email()
	if in.Active != nil {
		u.Active = *in.Active
	}
	x.saveUser(w, u)
}

// patchUser applies the PatchOp forms identity providers send: a path with
// a value ("active", "name.givenName", "emails[type eq \"work\"].value"), or
// no path and an object of attributes.
func (x *SCIM) patchUser(w http.ResponseWriter, r *http.Request) {
	u, err := x.user(r.PathValue("id"))
	if err != nil {
		fail(w, 404, "", "no such user")
		return
	}
	var in struct {
		Operations []struct {
			Op    string          `json:"op"`
			Path  string          `json:"path"`
			Value json.RawMessage `json:"value"`
		} `json:"Operations"`
	}
	if err := read(r, &in); err != nil {
		fail(w, 400, "invalidSyntax", "not a PatchOp")
		return
	}
	set := func(path string, v json.RawMessage) error {
		var s string
		str := func() string {
			if json.Unmarshal(v, &s) == nil {
				return s
			}
			return strings.Trim(string(v), `"`)
		}
		switch p := strings.ToLower(path); {
		case p == "active":
			b, err := boolValue(v)
			if err != nil {
				return err
			}
			u.Active = b
		case p == "username":
			u.UserName = str()
		case p == "externalid":
			u.ExternalID = str()
		case p == "displayname", p == "name.formatted":
			u.DisplayName = str()
		case p == "name.givenname":
			u.Given = str()
		case p == "name.familyname":
			u.Family = str()
		case strings.HasPrefix(p, "emails"):
			if strings.HasSuffix(p, ".value") {
				u.Email = str()
			} else {
				var es []email
				if json.Unmarshal(v, &es) == nil && len(es) > 0 {
					u.Email = userIn{Emails: es}.email()
				}
			}
		case p == "name":
			var n name
			if json.Unmarshal(v, &n) == nil {
				u.Given, u.Family = n.GivenName, n.FamilyName
				if n.Formatted != "" {
					u.DisplayName = n.Formatted
				}
			}
		}
		return nil // attributes Rewrap does not keep are accepted and ignored
	}
	for _, op := range in.Operations {
		switch strings.ToLower(op.Op) {
		case "add", "replace":
		case "remove":
			if strings.EqualFold(op.Path, "externalId") {
				u.ExternalID = ""
			}
			continue
		default:
			fail(w, 400, "invalidSyntax", "unknown op "+op.Op)
			return
		}
		if op.Path != "" {
			if err := set(op.Path, op.Value); err != nil {
				fail(w, 400, "invalidValue", err.Error())
				return
			}
			continue
		}
		var attrs map[string]json.RawMessage
		if json.Unmarshal(op.Value, &attrs) != nil {
			fail(w, 400, "invalidValue", "a PatchOp without a path needs an object value")
			return
		}
		for k, v := range attrs {
			if err := set(k, v); err != nil {
				fail(w, 400, "invalidValue", err.Error())
				return
			}
		}
	}
	x.saveUser(w, u)
}

// boolValue accepts true, "true" and "True" (Microsoft Entra ID sends
// strings).
func boolValue(v json.RawMessage) (bool, error) {
	var b bool
	if json.Unmarshal(v, &b) == nil {
		return b, nil
	}
	var s string
	if json.Unmarshal(v, &s) == nil {
		switch strings.ToLower(s) {
		case "true":
			return true, nil
		case "false":
			return false, nil
		}
	}
	return false, errors.New("active must be true or false")
}

func (x *SCIM) saveUser(w http.ResponseWriter, u user) {
	var n int
	x.db.QueryRow(`SELECT COUNT(*) FROM ee_scim_users WHERE LOWER(user_name) = LOWER(?) AND id <> ?`, u.UserName, u.ID).Scan(&n)
	if n > 0 {
		fail(w, 409, "uniqueness", "a user with this userName exists")
		return
	}
	u.Modified = x.ts()
	_, err := x.db.Exec(`UPDATE ee_scim_users SET user_name = ?, external_id = ?, active = ?, display_name = ?, given_name = ?, family_name = ?, email = ?, modified = ? WHERE id = ?`,
		u.UserName, u.ExternalID, u.Active, u.DisplayName, u.Given, u.Family, u.Email, u.Modified, u.ID)
	if err != nil {
		fail(w, 500, "", err.Error())
		return
	}
	x.users.UpdateManaged(u.UserID, u.Email, u.DisplayName)
	x.recompute(u.ID, "updated")
	write(w, 200, x.userJSON(u))
}

func (x *SCIM) deleteUser(w http.ResponseWriter, r *http.Request) {
	u, err := x.user(r.PathValue("id"))
	if err != nil {
		fail(w, 404, "", "no such user")
		return
	}
	// The account stays, disabled, so the audit log keeps naming it.
	x.users.SetAccess(u.UserID, "", nil, false, "deleted by the identity provider")
	x.db.Exec(`DELETE FROM ee_scim_members WHERE user_id = ?`, u.ID)
	x.db.Exec(`DELETE FROM ee_scim_users WHERE id = ?`, u.ID)
	w.WriteHeader(204)
}

// recompute sets a person's access from their groups and active flag.
func (x *SCIM) recompute(id, reason string) {
	u, err := x.user(id)
	if err != nil {
		return
	}
	var groups []string
	for _, g := range x.groupsOf(id) {
		groups = append(groups, g["display"])
	}
	role, scope := access.Resolve(groups, x.orgRoles, x.grants, "")
	if role == "" {
		reason += "; no group grants access"
	}
	if err := x.users.SetAccess(u.UserID, role, scope, u.Active, reason); err != nil {
		x.s.Audit("SCIM", "user.access.error", u.UserID, err.Error())
	}
}

// ---------------------------------------------------------------- groups

type member struct {
	Value   string `json:"value"`
	Display string `json:"display,omitempty"`
}

type groupIn struct {
	DisplayName string   `json:"displayName"`
	ExternalID  string   `json:"externalId"`
	Members     []member `json:"members"`
}

func (x *SCIM) groupJSON(id string, withMembers bool) (map[string]any, error) {
	var dn, ext, created, modified string
	err := x.db.QueryRow(`SELECT display_name, COALESCE(external_id,''), created, modified FROM ee_scim_groups WHERE id = ?`, id).Scan(&dn, &ext, &created, &modified)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"schemas": []string{schemaGroup}, "id": id, "displayName": dn,
		"meta": map[string]any{"resourceType": "Group", "created": created, "lastModified": modified, "location": "/scim/v2/Groups/" + id}}
	if ext != "" {
		out["externalId"] = ext
	}
	if withMembers {
		ms := []member{}
		rows, err := x.db.Query(`SELECT u.id, u.user_name FROM ee_scim_members m JOIN ee_scim_users u ON u.id = m.user_id WHERE m.group_id = ? ORDER BY u.user_name`, id)
		if err == nil {
			for rows.Next() {
				var m member
				if rows.Scan(&m.Value, &m.Display) == nil {
					ms = append(ms, m)
				}
			}
			rows.Close()
		}
		out["members"] = ms
	}
	return out, nil
}

func (x *SCIM) listGroups(w http.ResponseWriter, r *http.Request) {
	q, args := `SELECT id FROM ee_scim_groups`, []any{}
	if f := r.URL.Query().Get("filter"); f != "" {
		m := eqFilter.FindStringSubmatch(f)
		if m == nil {
			fail(w, 400, "invalidFilter", "only attr eq \"value\" filters are supported")
			return
		}
		col := map[string]string{"displayname": "display_name", "externalid": "external_id", "id": "id"}[strings.ToLower(m[1])]
		if col == "" {
			fail(w, 400, "invalidFilter", "unsupported filter attribute "+m[1])
			return
		}
		q, args = q+` WHERE `+col+` = ?`, append(args, strings.ReplaceAll(m[2], `\"`, `"`))
	}
	rows, err := x.db.Query(q+` ORDER BY display_name`, args...)
	if err != nil {
		fail(w, 500, "", err.Error())
		return
	}
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	members := !strings.Contains(r.URL.Query().Get("excludedAttributes"), "members")
	var all []any
	for _, id := range ids {
		if g, err := x.groupJSON(id, members); err == nil {
			all = append(all, g)
		}
	}
	list(w, r, all)
}

func (x *SCIM) getGroup(w http.ResponseWriter, r *http.Request) {
	g, err := x.groupJSON(r.PathValue("id"), !strings.Contains(r.URL.Query().Get("excludedAttributes"), "members"))
	if err != nil {
		fail(w, 404, "", "no such group")
		return
	}
	write(w, 200, g)
}

func (x *SCIM) createGroup(w http.ResponseWriter, r *http.Request) {
	var in groupIn
	if err := read(r, &in); err != nil || strings.TrimSpace(in.DisplayName) == "" {
		fail(w, 400, "invalidValue", "displayName is required")
		return
	}
	var n int
	x.db.QueryRow(`SELECT COUNT(*) FROM ee_scim_groups WHERE display_name = ?`, in.DisplayName).Scan(&n)
	if n > 0 {
		fail(w, 409, "uniqueness", "a group with this displayName exists")
		return
	}
	id, now := newID(), x.ts()
	if _, err := x.db.Exec(`INSERT INTO ee_scim_groups(id, display_name, external_id, created, modified) VALUES(?,?,?,?,?)`, id, in.DisplayName, in.ExternalID, now, now); err != nil {
		fail(w, 500, "", err.Error())
		return
	}
	x.s.Audit("SCIM", "group.create", id, in.DisplayName)
	x.setMembers(id, in.Members, "replace")
	g, _ := x.groupJSON(id, true)
	write(w, 201, g)
}

func (x *SCIM) putGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in groupIn
	if err := read(r, &in); err != nil || strings.TrimSpace(in.DisplayName) == "" {
		fail(w, 400, "invalidValue", "displayName is required")
		return
	}
	if !x.renameGroup(w, id, in.DisplayName) {
		return
	}
	x.db.Exec(`UPDATE ee_scim_groups SET external_id = ? WHERE id = ?`, in.ExternalID, id)
	x.setMembers(id, in.Members, "replace")
	g, _ := x.groupJSON(id, true)
	write(w, 200, g)
}

// renameGroup changes a group's name (which grants key on) and recomputes
// its members.
func (x *SCIM) renameGroup(w http.ResponseWriter, id, displayName string) bool {
	var cur string
	if err := x.db.QueryRow(`SELECT display_name FROM ee_scim_groups WHERE id = ?`, id).Scan(&cur); err != nil {
		fail(w, 404, "", "no such group")
		return false
	}
	if cur == displayName {
		return true
	}
	var n int
	x.db.QueryRow(`SELECT COUNT(*) FROM ee_scim_groups WHERE display_name = ? AND id <> ?`, displayName, id).Scan(&n)
	if n > 0 {
		fail(w, 409, "uniqueness", "a group with this displayName exists")
		return false
	}
	x.db.Exec(`UPDATE ee_scim_groups SET display_name = ?, modified = ? WHERE id = ?`, displayName, x.ts(), id)
	x.s.Audit("SCIM", "group.rename", id, cur+" -> "+displayName)
	for _, m := range x.memberIDs(id) {
		x.recompute(m, "group renamed")
	}
	return true
}

func (x *SCIM) memberIDs(group string) []string {
	rows, err := x.db.Query(`SELECT user_id FROM ee_scim_members WHERE group_id = ?`, group)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			out = append(out, id)
		}
	}
	return out
}

// setMembers adds, removes or replaces members, and recomputes everyone
// whose memberships changed.
func (x *SCIM) setMembers(group string, ms []member, op string) {
	before := map[string]bool{}
	for _, id := range x.memberIDs(group) {
		before[id] = true
	}
	after := map[string]bool{}
	if op != "replace" {
		for id := range before {
			after[id] = true
		}
	}
	for _, m := range ms {
		var n int
		if x.db.QueryRow(`SELECT COUNT(*) FROM ee_scim_users WHERE id = ?`, m.Value).Scan(&n); n == 0 {
			continue // unknown users are ignored
		}
		if op == "remove" {
			delete(after, m.Value)
		} else {
			after[m.Value] = true
		}
	}
	changed := map[string]bool{}
	for id := range before {
		if !after[id] {
			x.db.Exec(`DELETE FROM ee_scim_members WHERE group_id = ? AND user_id = ?`, group, id)
			changed[id] = true
		}
	}
	for id := range after {
		if !before[id] {
			x.db.Exec(`INSERT INTO ee_scim_members(group_id, user_id) VALUES(?,?)`, group, id)
			changed[id] = true
		}
	}
	if len(changed) > 0 {
		x.db.Exec(`UPDATE ee_scim_groups SET modified = ? WHERE id = ?`, x.ts(), group)
		x.s.Audit("SCIM", "group.members", group, fmt.Sprintf("%d changed", len(changed)))
	}
	for id := range changed {
		x.recompute(id, "group membership changed")
	}
}

// memberPath matches members[value eq "id"].
var memberPath = regexp.MustCompile(`^members\[value eq "([^"]+)"\]$`)

func (x *SCIM) patchGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := x.groupJSON(id, false); err != nil {
		fail(w, 404, "", "no such group")
		return
	}
	var in struct {
		Operations []struct {
			Op    string          `json:"op"`
			Path  string          `json:"path"`
			Value json.RawMessage `json:"value"`
		} `json:"Operations"`
	}
	if err := read(r, &in); err != nil {
		fail(w, 400, "invalidSyntax", "not a PatchOp")
		return
	}
	for _, op := range in.Operations {
		kind := strings.ToLower(op.Op)
		if kind != "add" && kind != "remove" && kind != "replace" {
			fail(w, 400, "invalidSyntax", "unknown op "+op.Op)
			return
		}
		path := op.Path
		switch {
		case strings.EqualFold(path, "members"):
			var ms []member
			if kind != "remove" || len(op.Value) > 0 {
				if err := json.Unmarshal(op.Value, &ms); err != nil {
					fail(w, 400, "invalidValue", "members must be a list of {value}")
					return
				}
			}
			if kind == "remove" && len(ms) == 0 {
				kind = "replace" // remove all members
			}
			x.setMembers(id, ms, kind)
		case memberPath.MatchString(path) && kind == "remove":
			x.setMembers(id, []member{{Value: memberPath.FindStringSubmatch(path)[1]}}, "remove")
		case strings.EqualFold(path, "displayName"):
			var dn string
			if json.Unmarshal(op.Value, &dn) != nil || strings.TrimSpace(dn) == "" {
				fail(w, 400, "invalidValue", "displayName must be a non-empty string")
				return
			}
			if !x.renameGroup(w, id, dn) {
				return
			}
		case strings.EqualFold(path, "externalId"):
			var e string
			json.Unmarshal(op.Value, &e)
			x.db.Exec(`UPDATE ee_scim_groups SET external_id = ? WHERE id = ?`, e, id)
		case path == "":
			var attrs struct {
				DisplayName *string  `json:"displayName"`
				Members     []member `json:"members"`
			}
			if json.Unmarshal(op.Value, &attrs) != nil {
				fail(w, 400, "invalidValue", "a PatchOp without a path needs an object value")
				return
			}
			if attrs.DisplayName != nil {
				if strings.TrimSpace(*attrs.DisplayName) == "" {
					fail(w, 400, "invalidValue", "displayName must be a non-empty string")
					return
				}
				if !x.renameGroup(w, id, *attrs.DisplayName) {
					return
				}
			}
			if attrs.Members != nil {
				x.setMembers(id, attrs.Members, kind)
			}
		default:
			fail(w, 400, "invalidPath", "unsupported path "+path)
			return
		}
	}
	g, _ := x.groupJSON(id, true)
	write(w, 200, g)
}

func (x *SCIM) deleteGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := x.groupJSON(id, false); err != nil {
		fail(w, 404, "", "no such group")
		return
	}
	members := x.memberIDs(id)
	x.db.Exec(`DELETE FROM ee_scim_members WHERE group_id = ?`, id)
	x.db.Exec(`DELETE FROM ee_scim_groups WHERE id = ?`, id)
	x.s.Audit("SCIM", "group.delete", id, "")
	for _, m := range members {
		x.recompute(m, "group deleted")
	}
	w.WriteHeader(204)
}
