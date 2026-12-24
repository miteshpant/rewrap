// SPDX-License-Identifier: FSL-1.1-ALv2

package agentwatch

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func caps(t *testing.T, goos, h string, procs []RawProcess) map[string]Capabilities {
	t.Helper()
	out := map[string]Capabilities{}
	for f, a := range byFamily(scan(t, goos, []Home{{User: "ana", Path: h}}, procs), "ana") {
		out[f] = a.Capabilities
	}
	return out
}

func TestCapabilityDefaults(t *testing.T) {
	c := caps(t, "darwin", home(t, "darwin"), nil)
	want := map[string]string{ // family: approval shell network sandbox reads
		"claude-code":    "ask some allowed none user", // settings.json allows Bash(npm test)
		"claude-desktop": "ask none unknown none mcp",
		"cursor":         "unknown ask allowed none user",
		"vscode-copilot": "ask ask allowed none user",
		"codex":          "auto any restricted workspace-write user", // approval_policy never, default sandbox
		"gemini-cli":     "ask ask allowed none user",
		"windsurf":       "unknown unknown allowed none user",
		"aider":          "ask ask allowed none user",
		"continue":       "unknown unknown allowed none user",
	}
	for f, w := range want {
		x := c[f]
		if got := strings.Join([]string{x.Approval, x.Shell, x.Network, x.Sandbox, x.Reads}, " "); got != w {
			t.Errorf("%s: %s, want %s (why: %v)", f, got, w, x.Why)
		}
	}
	if cmds := c["claude-code"].Commands; len(cmds) != 1 || cmds[0] != "npm" {
		t.Errorf("claude-code commands %v, want the name only", cmds)
	}
}

func TestCapabilitySettings(t *testing.T) {
	h := t.TempDir()
	keys := filepath.Join(h, "keys")
	os.MkdirAll(keys, 0o700)
	write(t, filepath.Join(h, ".claude", "settings.json"), `{"permissions":{"defaultMode":"bypassPermissions","deny":["Read(~/.ssh/**)","Read(./.env)"],"additionalDirectories":["/srv/shared"]}}`)
	write(t, filepath.Join(h, ".claude.json"), `{"mcpServers":{"fs":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem","`+filepath.ToSlash(keys)+`","/does/not/exist"]}}}`)
	write(t, filepath.Join(h, ".codex", "config.toml"), "approval_policy = \"never\"\nsandbox_mode = \"danger-full-access\"\n")
	write(t, filepath.Join(h, ".gemini", "settings.json"), `{"tools":{"sandbox":"docker","exclude":["run_shell_command"]}}`)
	write(t, filepath.Join(h, ".cursor", "cli-config.json"), `{"permissions":{"allow":["Shell(*)"],"deny":["Read(**/*.pem)"]}}`)
	os.MkdirAll(filepath.Join(h, ".vscode", "extensions", "github.copilot-chat-0.31.0"), 0o700)
	write(t, filepath.Join(h, ".config", "Code", "User", "settings.json"), `{"chat.tools.autoApprove": true, "chat.tools.terminal.autoApprove": {"git status": true, "rm": false}}`)
	write(t, filepath.Join(h, ".aider.conf.yml"), "yes-always: true\n")
	c := caps(t, "linux", h, nil)

	cc := c["claude-code"]
	if !cc.Bypass() || cc.Shell != "any" || strings.Join(cc.DenyRead, ",") != "./.env,~/.ssh/**" {
		t.Errorf("claude-code: %+v", cc)
	}
	if strings.Join(cc.ExtraDirs, ",") != "/srv/shared,"+keys {
		t.Errorf("claude-code extra dirs %v: additionalDirectories and the file server's existing folder", cc.ExtraDirs)
	}
	if x := c["codex"]; !x.Bypass() || x.Sandbox != "none" || x.Network != "allowed" {
		t.Errorf("codex: %+v", x)
	}
	if x := c["gemini-cli"]; x.Shell != "none" || x.Sandbox != "workspace-write" {
		t.Errorf("gemini: %+v", x)
	}
	if x := c["cursor"]; x.Shell != "any" || len(x.DenyRead) != 1 {
		t.Errorf("cursor: %+v", x)
	}
	if x := c["vscode-copilot"]; !x.Bypass() || strings.Join(x.Commands, ",") != "git" {
		t.Errorf("vscode: %+v", x)
	}
	if x := c["aider"]; !x.Bypass() {
		t.Errorf("aider: %+v", x)
	}
}

func TestCodexSandboxSettings(t *testing.T) {
	h := t.TempDir()
	write(t, filepath.Join(h, ".codex", "config.toml"), `approval_policy = "on-request" # ask
[sandbox_workspace_write]
network_access = true
writable_roots = ["/srv/build", "/tmp/out"]
`)
	x := caps(t, "linux", h, nil)["codex"]
	if x.Approval != "ask" || x.Network != "allowed" || strings.Join(x.ExtraDirs, ",") != "/srv/build,/tmp/out" {
		t.Errorf("%+v", x)
	}
}

func TestBypassFromRunningProcess(t *testing.T) {
	h := t.TempDir()
	write(t, filepath.Join(h, ".claude", "settings.json"), `{}`)
	procs := []RawProcess{{PID: 1, User: "ana", Exe: "claude", Cmdline: "claude --dangerously-skip-permissions -p fix " + secret}}
	r := scan(t, "linux", []Home{{User: "ana", Path: h}}, procs)
	a := byFamily(r, "ana")["claude-code"]
	if !a.Capabilities.Bypass() || len(a.Processes) != 1 || a.Processes[0].Modes[0] != modeBypass {
		t.Fatalf("%+v", a)
	}
	// Without the flag, the same process is not bypass.
	procs[0].Cmdline = "claude -p hello"
	if byFamily(scan(t, "linux", []Home{{User: "ana", Path: h}}, procs), "ana")["claude-code"].Capabilities.Bypass() {
		t.Fatal("bypass without the flag")
	}
}

func TestHelpersPerms(t *testing.T) {
	if firstWord("npm test:*") != "npm" || firstWord("git status") != "git" {
		t.Error("firstWord")
	}
	if a, ok := ruleArg("Bash(curl x)", "Bash"); !ok || a != "curl x" {
		t.Error("ruleArg")
	}
	if !yamlTrue([]byte("model: x\nyes-always: yes\n"), "yes-always") || yamlTrue([]byte("yes-always: false"), "yes-always") {
		t.Error("yamlTrue")
	}
}
