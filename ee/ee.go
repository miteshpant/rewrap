// Package ee assembles the team features of rewrap-server:
// single sign-on, user accounts and roles, personal API tokens, compliance
// packs, organization-wide CBOM, migration planning and board reports, audit
// export and SIEM forwarding.
//
// They are part of every rewrap-server build; point
// REWRAP_EE_CONFIG at a JSON file (see docs/team-features.md).
//
// SPDX-License-Identifier: FSL-1.1-ALv2
package ee

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/miteshpant/rewrap/ee/access"
	"github.com/miteshpant/rewrap/ee/agentwatch"
	"github.com/miteshpant/rewrap/ee/auditx"
	"github.com/miteshpant/rewrap/ee/compliance"
	"github.com/miteshpant/rewrap/ee/planning"
	"github.com/miteshpant/rewrap/ee/scim"
	"github.com/miteshpant/rewrap/ee/sso"
	"github.com/miteshpant/rewrap/ee/users"
	"github.com/miteshpant/rewrap/server"
)

// Config is the enterprise configuration file.
type Config struct {
	SSO          *sso.Config `json:"sso,omitempty"`
	SessionTTL   string      `json:"session_ttl,omitempty"`
	SecureCookie *bool       `json:"secure_cookie,omitempty"` // default true; false only for local plain HTTP
	// TokenSignInDays, when set, stops personal API tokens working once
	// their owner has not signed in for that many days (accounts SCIM
	// manages are exempt). Use it with single sign-on without SCIM, so the
	// tokens of people who left stop working.
	TokenSignInDays int                   `json:"token_sign_in_days,omitempty"`
	AuditForward    *auditx.ForwardConfig `json:"audit_forward,omitempty"`
	// Tickets connects the migration plan to Jira or ServiceNow.
	Tickets *planning.TicketsConfig `json:"tickets,omitempty"`
	// Access grants identity-provider groups a role, for the whole
	// organization or limited to some systems or business units. Used by
	// single sign-on and SCIM.
	Access []access.Grant `json:"access,omitempty"`
	// SCIM lets the identity provider create and remove accounts.
	SCIM *scim.Config `json:"scim,omitempty"`
	// LicenseFile is ignored: every feature is free since v0.2.0. It is still
	// accepted so configuration files written for v0.1.0 keep loading.
	LicenseFile string `json:"license_file,omitempty"`
}

// Load reads a JSON config. The SSO client secret may be left empty and
// supplied with REWRAP_OIDC_CLIENT_SECRET (or the variable client_secret_env
// names).
func Load(path string) (Config, error) {
	var c Config
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		var se *json.SyntaxError
		var te *json.UnmarshalTypeError
		switch {
		case errors.As(err, &se):
			return c, fmt.Errorf("ee config %s: %s: %w", path, lineCol(b, se.Offset), err)
		case errors.As(err, &te):
			return c, fmt.Errorf("ee config %s: %s: %w", path, lineCol(b, te.Offset), err)
		}
		return c, fmt.Errorf("ee config %s: %w", path, err)
	}
	if c.SSO != nil && c.SSO.ClientSecret == "" {
		env := c.SSO.ClientSecretEnv
		if env == "" {
			env = "REWRAP_OIDC_CLIENT_SECRET"
		}
		c.SSO.ClientSecret = os.Getenv(env)
	}
	return c, nil
}

// lineCol turns the decoder's offset (just past the byte at fault) into
// "line L, column C" of that byte, for error messages.
func lineCol(b []byte, off int64) string {
	off = min(max(off-1, 0), int64(len(b)))
	line := 1 + bytes.Count(b[:off], []byte("\n"))
	col := off - int64(bytes.LastIndexByte(b[:off], '\n'))
	return fmt.Sprintf("line %d, column %d", line, col)
}

// Extensions builds the extensions for a config.
func Extensions(c Config) ([]server.Extension, error) {
	ttl := 12 * time.Hour
	if c.SessionTTL != "" {
		d, err := time.ParseDuration(c.SessionTTL)
		if err != nil {
			return nil, fmt.Errorf("session_ttl: %w", err)
		}
		ttl = d
	}
	if c.TokenSignInDays < 0 {
		return nil, fmt.Errorf("token_sign_in_days must be a number of days, or 0 for no limit")
	}
	u := users.New(users.Config{SessionTTL: ttl, InsecureCookie: c.SecureCookie != nil && !*c.SecureCookie, TokenSignInDays: c.TokenSignInDays})
	pl := &planning.Extension{Tickets: c.Tickets}
	exts := []server.Extension{u, &compliance.Extension{}, &auditx.Export{}, pl, &agentwatch.Extension{Tracker: pl.TicketTracker}}
	var orgRoles map[string]string
	grants := append([]access.Grant(nil), c.Access...)
	if c.SSO != nil {
		sc := *c.SSO
		sc.Access = append(append([]access.Grant(nil), sc.Access...), c.Access...)
		orgRoles, grants = sc.RoleMap, sc.Access
		exts = append(exts, sso.New(sc, u))
	}
	if c.SCIM != nil {
		exts = append(exts, scim.New(*c.SCIM, u, orgRoles, grants))
	}
	if c.AuditForward != nil {
		exts = append(exts, &auditx.Forwarder{Config: *c.AuditForward})
	}
	return exts, nil
}
