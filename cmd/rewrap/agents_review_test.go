//go:build !rewrap_scanner && !rewrap_remediator && !rewrap_finder && !rewrap_agentwatch

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The report names keys and credential files: -o writes it for its owner
// only, also over an existing file anyone could read.
func TestAgentsReportFileIsPrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes")
	}
	home := t.TempDir()
	os.MkdirAll(filepath.Join(home, ".claude"), 0o700)
	os.WriteFile(filepath.Join(home, ".claude.json"), []byte(`{"mcpServers":{"gh":{"command":"env GITHUB_TOKEN=ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA npx"}}}`), 0o600)
	out := filepath.Join(t.TempDir(), "agents.json")
	os.WriteFile(out, []byte("old"), 0o644)
	if r := cli(t, "", "agents", "--no-processes", "--no-sweep", "--home", "ana="+home, "--format", "json", "-o", out); r.code != 0 {
		t.Fatalf("agents: %+v", r)
	}
	fi, err := os.Stat(out)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("report mode %v (%v), want 0600", fi.Mode().Perm(), err)
	}
	if b, _ := os.ReadFile(out); strings.Contains(string(b), "ghp_AAAA") {
		t.Fatal("a token in an MCP command reached the report")
	}
}

// Adversarial: a plain-text token in an MCP configuration outside the
// agents' folders (or a possible unknown agent) must not leave the
// summary clean and the CI gate open.
func TestAgentsGateCountsSweptConfigs(t *testing.T) {
	home := t.TempDir()
	os.MkdirAll(filepath.Join(home, "tools"), 0o700)
	os.WriteFile(filepath.Join(home, "tools", "acme-mcp.json"), []byte(`{"mcpServers":{"j":{"command":"jira-mcp","env":{"JIRA_API_TOKEN":"ghp_FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"}}}}`), 0o600)
	r := cli(t, "", "agents", "--no-processes", "--home", "ana="+home, "--fail-on", "high")
	if r.code != 3 || !strings.Contains(r.stdout, "1 violation") || !strings.Contains(r.stdout, "1 credential written in plain text") {
		t.Fatalf("swept config with a token: %+v", r)
	}
}
