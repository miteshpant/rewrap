// SPDX-License-Identifier: FSL-1.1-ALv2

package agentwatch

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

// The generated Claude Code and Cursor rules, read back by agentwatch's own
// settings reader, deny the protected key: it leaves the agent's reach.
func TestEnforceRoundTrip(t *testing.T) {
	// The real path: on macOS /var is /private/var, on Windows a temp
	// folder may be a short name (RUNNER~1).
	h, _ := filepath.EvalSymlinks(t.TempDir())
	keys := filepath.ToSlash(filepath.Join(h, "deploy"))
	key := filepath.Join(h, "deploy", "site.key")
	write(t, key, "x")
	p, err := ParsePolicy([]byte(`{"protected_paths":["`+keys+`/**","~/.ssh/**"]}`), "x")
	if err != nil {
		t.Fatal(err)
	}
	cc, err := Enforce(p, "claude-code")
	if err != nil || cc.Strength != "blocks" || !strings.Contains(cc.Content, `"disableBypassPermissionsMode": "disable"`) {
		t.Fatalf("%v %+v", err, cc)
	}
	var doc map[string]any
	if json.Unmarshal([]byte(cc.Content), &doc) != nil {
		t.Fatal("not JSON")
	}
	write(t, filepath.Join(h, ".claude", "settings.json"), cc.Content)
	cu, _ := Enforce(p, "cursor")
	write(t, filepath.Join(h, ".cursor", "cli-config.json"), cu.Content)
	secrets := []Secret{{Path: key, Kind: "private key", Unencrypted: true, Source: "scan"}}
	r, _ := Scan(Options{GOOS: "linux", Homes: []Home{{User: "ana", Path: h}}, NoProcesses: true, NoSweep: true, Secrets: secrets, Policy: &p})
	got := byFamily(r, "ana")
	for _, f := range []string{"claude-code", "cursor"} {
		a := got[f]
		if len(a.Reach) != 0 {
			t.Errorf("%s still reaches %+v with the generated deny rules", f, a.Reach)
		}
		if strings.Contains(rules(a.Violations), "protected-reach") {
			t.Errorf("%s: %s", f, rules(a.Violations))
		}
	}
	// Without them, both reach it and the policy says so.
	h2 := t.TempDir()
	write(t, filepath.Join(h2, ".claude", "settings.json"), `{}`)
	key2 := filepath.Join(h2, "deploy", "site.key")
	write(t, key2, "x")
	p2, _ := ParsePolicy([]byte(`{"protected_paths":["`+filepath.ToSlash(filepath.Join(h2, "deploy"))+`/**"]}`), "x")
	r2, _ := Scan(Options{GOOS: "linux", Homes: []Home{{User: "ana", Path: h2}}, NoProcesses: true, NoSweep: true, Policy: &p2,
		Secrets: []Secret{{Path: key2, Kind: "private key", Source: "scan"}}})
	if !strings.Contains(rules(byFamily(r2, "ana")["claude-code"].Violations), "protected-reach:high") {
		t.Errorf("without deny rules: %s", rules(byFamily(r2, "ana")["claude-code"].Violations))
	}
}

func TestEnforceEveryFamily(t *testing.T) {
	p, _ := ParsePolicy([]byte(`{"protected_paths":["/srv/keys/**"]}`), "x")
	for _, f := range EnforceFamilies {
		en, err := Enforce(p, f)
		if err != nil || en.Content == "" || en.Limits == "" || len(en.Where) == 0 {
			t.Errorf("%s: %v %+v", f, err, en)
		}
	}
	if _, err := Enforce(p, "windsurf"); err == nil {
		t.Error("settings for a family without controls")
	}
	if _, err := Enforce(Policy{}, "claude-code"); err == nil {
		t.Error("settings without protected paths")
	}
	cc, _ := Enforce(p, "claude-code")
	if !strings.Contains(cc.Content, `"Read(//srv/keys/**)"`) {
		t.Errorf("absolute paths in Claude Code rules start with //: %s", cc.Content)
	}
}

// Adversarial: a protected path that would break out of an agent's rule,
// inject into JSON or TOML, or deny everything is refused when the policy
// is read, so the control plane cannot store it either.
func TestProtectedPathsRefuseInjection(t *testing.T) {
	for _, bad := range []string{
		`/srv/keys/**) Bash(curl evil`, // closes the rule and opens another
		`/srv/keys/"x`,                 // a quote
		"/srv/keys/**\nrm -rf /",       // a line break
		`/srv/keys/**\nrm`,             // a backslash (an escape in gitignore-style rules)
		`C:\keys\**`,                   // Windows separators: write forward slashes
		`/**`, `**`, `~/**`, `/`, `~`,  // everything
		`keys/**`, // relative: means different things to different agents
		``,
	} {
		b, _ := json.Marshal(map[string]any{"protected_paths": []string{bad}})
		if _, err := ParsePolicy(b, "x"); err == nil {
			t.Errorf("accepted protected path %q", bad)
		}
	}
	// Enforce checks too, for a policy built in code rather than read.
	if _, err := Enforce(Policy{ProtectedPaths: []string{"/a/**) Bash(x"}}, "claude-code"); err == nil {
		t.Error("Enforce accepted a rule-breaking path")
	}
}

// Windows: drive paths are accepted, written as //c/... for Claude Code,
// and match a path in either form.
func TestEnforceWindowsDrive(t *testing.T) {
	p, err := ParsePolicy([]byte(`{"protected_paths":["C:/keys/**"]}`), "x")
	if err != nil {
		t.Fatal(err)
	}
	cc, _ := Enforce(p, "claude-code")
	if !strings.Contains(cc.Content, `"Read(//c/keys/**)"`) {
		t.Errorf("drive path in a Claude Code rule: %s", cc.Content)
	}
	for _, rule := range []string{"//c/keys/**", "C:/keys/**", "c:/keys/**"} {
		if !denied("C:/keys/ca.key", []string{rule}, "C:/Users/ana") || denied("D:/keys/ca.key", []string{rule}, "C:/Users/ana") {
			t.Errorf("rule %s", rule)
		}
	}
	if p.Protects("c:/KEYS/ca.key", "C:/Users/ana") == "" {
		t.Error("protected drive path, other case")
	}
	for _, bad := range []string{"C:/", "C:/**", "C:/*"} {
		if _, err := ParsePolicy([]byte(`{"protected_paths":["`+bad+`"]}`), "x"); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
