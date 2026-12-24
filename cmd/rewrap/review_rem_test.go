//go:build !rewrap_scanner && !rewrap_remediator && !rewrap_finder && !rewrap_agentwatch

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// REM-3: migrating to a classical policy is not presented as an upgrade.
func TestMigratePromptSaysClassicalTargetIsNotAnUpgrade(t *testing.T) {
	dir := t.TempDir()
	kr := filepath.Join(dir, "k.json")
	cli(t, "", "keygen", "--keyring", kr, "--scheme", "X25519")
	data := filepath.Join(dir, "data")
	os.MkdirAll(data, 0o700)
	r := cli(t, "n\n", "migrate", "--keyring", kr, "--policy", "legacy-x25519", data)
	if r.code == 0 || strings.Contains(r.stderr, "Upgrade cryptography") || !strings.Contains(r.stderr, "NOT post-quantum") {
		t.Fatalf("prompt: %+v", r)
	}
	r = cli(t, "n\n", "migrate", "--keyring", kr, data)
	if !strings.Contains(r.stderr, "Upgrade cryptography") {
		t.Fatalf("prompt for a post-quantum policy: %+v", r)
	}
}
