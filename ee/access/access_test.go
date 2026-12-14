package access

import (
	"reflect"
	"testing"

	"github.com/miteshpant/rewrap/server/api"
)

func TestResolve(t *testing.T) {
	org := map[string]string{"rewrap-admins": "admin", "security": "viewer"}
	grants := []Grant{
		{Group: "payroll-eng", Role: "operator", Systems: []string{"payroll"}},
		{Group: "finance", Role: "viewer", BusinessUnits: []string{"Finance"}},
		{Group: "auditors", Role: "viewer"}, // organization-wide via grants too
	}
	for _, c := range []struct {
		groups []string
		role   string
		scope  *api.Scope
	}{
		{[]string{"rewrap-admins", "payroll-eng"}, "admin", nil}, // an org-wide group wins
		{[]string{"security"}, "viewer", nil},
		{[]string{"auditors"}, "viewer", nil},
		{[]string{"payroll-eng"}, "operator", &api.Scope{Systems: []string{"payroll"}}},
		{[]string{"payroll-eng", "finance"}, "operator", &api.Scope{Systems: []string{"payroll"}, BusinessUnits: []string{"Finance"}}},
		{[]string{"unknown"}, "", nil},
		{nil, "", nil},
	} {
		role, scope := Resolve(c.groups, org, grants, "")
		if role != c.role || !reflect.DeepEqual(scope, c.scope) {
			t.Errorf("%v: got %q %+v, want %q %+v", c.groups, role, scope, c.role, c.scope)
		}
	}
	if role, scope := Resolve(nil, org, grants, "viewer"); role != "viewer" || scope != nil {
		t.Errorf("default role: %q %+v", role, scope)
	}
}

func TestValidate(t *testing.T) {
	if err := Validate([]Grant{{Group: "g", Role: "admin", Systems: []string{"x"}}}); err == nil {
		t.Error("a scoped admin was accepted")
	}
	if err := Validate([]Grant{{Group: "g", Role: "owner"}}); err == nil {
		t.Error("an unknown role was accepted")
	}
	if err := Validate([]Grant{{Role: "viewer"}}); err == nil {
		t.Error("a grant without a group was accepted")
	}
	if err := Validate([]Grant{{Group: "g", Role: "admin"}, {Group: "h", Role: "operator", BusinessUnits: []string{"EMEA"}}}); err != nil {
		t.Error(err)
	}
}

// The default role does not widen a scoped grant.
func TestDefaultRoleDoesNotWidenScope(t *testing.T) {
	grants := []Grant{{Group: "payroll-team", Role: "operator", Systems: []string{"payroll"}}}
	role, sc := Resolve([]string{"payroll-team"}, nil, grants, "viewer")
	if role != "operator" || sc == nil || len(sc.Systems) != 1 {
		t.Fatalf("scoped person got %q %+v", role, sc)
	}
	if role, sc := Resolve([]string{"other"}, nil, grants, "viewer"); role != "viewer" || sc != nil {
		t.Fatalf("unmatched person got %q %+v", role, sc)
	}
}
