// Package access turns identity-provider groups into a Rewrap role and
// scope, the same way for single sign-on and SCIM provisioning.
//
// A grant gives a group a role, for the whole organization or, when it names
// systems or business units, for those only. A person in any
// organization-wide group gets the whole organization with the highest such
// role. Otherwise their scoped groups add up: the union of their systems and
// business units, with the highest of their roles (at most operator). One
// account has one role and one scope; for a different role on other
// applications, use an organization-wide group.
//
// SPDX-License-Identifier: FSL-1.1-ALv2
package access

import (
	"fmt"
	"sort"

	"github.com/miteshpant/rewrap/server/api"
)

// Grant maps a group to access.
type Grant struct {
	Group         string   `json:"group"`
	Role          string   `json:"role"`
	Systems       []string `json:"systems,omitempty"`
	BusinessUnits []string `json:"business_units,omitempty"`
}

// Scoped reports whether the grant is limited to some systems.
func (g Grant) Scoped() bool { return len(g.Systems) > 0 || len(g.BusinessUnits) > 0 }

// Validate checks grants: known roles, and scoped ones at most operator.
func Validate(gs []Grant) error {
	for _, g := range gs {
		if g.Group == "" {
			return fmt.Errorf("access: a grant needs a group")
		}
		if api.RoleRank(g.Role) == 0 {
			return fmt.Errorf("access: group %q: role must be viewer, operator or admin", g.Group)
		}
		if g.Scoped() && api.RoleRank(g.Role) > api.RoleRank(api.MaxScopedRole) {
			return fmt.Errorf("access: group %q: a grant limited to some systems can be at most %s", g.Group, api.MaxScopedRole)
		}
	}
	return nil
}

// Resolve returns the access a person's groups give. orgRoles maps groups
// to organization-wide roles (single sign-on's role_map); defaultRole
// applies to people no role_map entry or grant matches. An empty role means
// no access.
func Resolve(groups []string, orgRoles map[string]string, grants []Grant, defaultRole string) (role string, scope *api.Scope) {
	in := map[string]bool{}
	for _, g := range groups {
		in[g] = true
	}
	// The default role applies only to people no grant matches: it must
	// not widen someone a scoped grant limits to their applications.
	org := ""
	better := func(cur, r string) string {
		if api.RoleRank(r) > api.RoleRank(cur) {
			return r
		}
		return cur
	}
	for g, r := range orgRoles {
		if in[g] {
			org = better(org, r)
		}
	}
	var scoped string
	systems, units := map[string]bool{}, map[string]bool{}
	for _, gr := range grants {
		if !in[gr.Group] {
			continue
		}
		if !gr.Scoped() {
			org = better(org, gr.Role)
			continue
		}
		scoped = better(scoped, gr.Role)
		for _, s := range gr.Systems {
			systems[s] = true
		}
		for _, u := range gr.BusinessUnits {
			units[u] = true
		}
	}
	if org != "" {
		return org, nil
	}
	if scoped == "" {
		return defaultRole, nil
	}
	return scoped, &api.Scope{Systems: sorted(systems), BusinessUnits: sorted(units)}
}

func sorted(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
