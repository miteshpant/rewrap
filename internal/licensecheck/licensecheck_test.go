// Package licensecheck keeps the license split sound: Apache-2.0 packages
// (libraries, CLI, HSM provider) must not import AGPL-3.0 packages (server,
// agent and team features), or the Apache-2.0 binaries would be AGPL-3.0.
package licensecheck

import (
	"os/exec"
	"strings"
	"testing"
)

const mod = "github.com/miteshpant/rewrap"

func agpl(pkg string) bool {
	p := strings.TrimPrefix(pkg, mod+"/")
	if p == pkg {
		return false
	}
	if strings.HasPrefix(p, "ee/hsm") {
		return false
	}
	for _, dir := range []string{"server", "agent", "ee", "cmd/rewrap-server", "cmd/rewrap-agent"} {
		if p == dir || strings.HasPrefix(p, dir+"/") {
			return true
		}
	}
	return false
}

func TestApacheCodeDoesNotImportAGPL(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go list")
	}
	for _, tags := range []string{"", "hsm"} {
		args := []string{"list", "-deps", "-f", "{{.ImportPath}}"}
		if tags != "" {
			args = append(args, "-tags", tags)
		}
		for _, root := range []string{mod, mod + "/pkg/...", mod + "/cmd/rewrap", mod + "/ee/hsm"} {
			cmd := exec.Command("go", append(args, root)...)
			cmd.Dir = "../.."
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("go list %s: %v", root, err)
			}
			for _, dep := range strings.Fields(string(out)) {
				if agpl(dep) {
					t.Errorf("Apache-2.0 %s (tags %q) depends on AGPL-3.0 package %s", root, tags, dep)
				}
			}
		}
	}
}

func TestClassification(t *testing.T) {
	for p, want := range map[string]bool{
		mod + "/server": true, mod + "/server/api": true, mod + "/ee/sso": true, mod + "/agent": true,
		mod + "/cmd/rewrap-server": true, mod + "/ee/hsm": false, mod + "/pkg/scan": false, mod + "/cmd/rewrap": false,
		mod + "/serverless": false, "golang.org/x/crypto": false,
	} {
		if agpl(p) != want {
			t.Errorf("agpl(%s) = %v", p, !want)
		}
	}
}
