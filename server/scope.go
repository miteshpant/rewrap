// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"errors"
	"net/http"

	"github.com/miteshpant/rewrap/server/api"
)

// People can be limited to some systems or business units (a Principal's
// Scope). Every route refuses a scoped principal unless it was registered
// with RouteScoped, which promises to show and change only what is in the
// scope: a feature that does not know about scopes fails closed.

// Scoper answers, for one scope, which locations are in it.
type Scoper interface {
	// Finding: a finding at loc (from a scan run on host) is in scope.
	Finding(loc, host string) bool
	// Reaches: something in scope lies at or under loc (sources, agents).
	Reaches(loc, host string) bool
	// Covers: everything at or under loc is in scope (it may be changed).
	Covers(loc, host string) bool
	// Key names the scope's systems, for caches.
	Key() string
}

// ScopeResolver turns a scope into a Scoper (the planning extension knows
// the systems).
type ScopeResolver func(*api.Scope) (Scoper, error)

// SetScopeResolver installs the resolver. Without one, scoped principals
// are refused everywhere.
func (s *Server) SetScopeResolver(r ScopeResolver) { s.scopes = r }

var errNoScopes = errors.New("access limited to some applications is not available: the planning feature that defines them is not loaded")

// ScoperFor returns the principal's Scoper, or nil for the whole
// organization.
func (s *Server) ScoperFor(p *api.Principal) (Scoper, error) {
	if p == nil || p.Scope == nil {
		return nil, nil
	}
	if s.scopes == nil {
		return nil, errNoScopes
	}
	return s.scopes(p.Scope)
}

// RouteScoped registers a route that people limited to some systems may
// use; the handler must apply ScoperFor's answer to everything it shows or
// changes.
func (s *Server) RouteScoped(pattern, minRole string, h ctxHandler) {
	s.route(pattern, minRole, true, h)
}

// scopedRefused answers a scoped principal on a route that does not know
// about scopes.
func scopedRefused(w http.ResponseWriter) {
	writeErr(w, 403, "not available to people whose access is limited to some applications")
}
