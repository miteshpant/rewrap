// SPDX-License-Identifier: FSL-1.1-ALv2

package agentwatch

import (
	"path/filepath"
	"strings"
)

// Family is one kind of AI agent: how to recognize its processes and where
// it keeps its configuration on each operating system.
type Family struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Vendor string `json:"vendor"`
	// Custom families come from a families file (LoadFamilies).
	Custom bool `json:"custom,omitempty"`
	// exes are executable base names (without .exe), compared without
	// case; args are substrings of a process's command line that identify
	// it when the executable is generic (node, python).
	exes []string
	args []string
	// configs returns the files and folders that show the agent is
	// installed for the user whose home is home.
	configs func(goos, home string) []configSpec
	// needs, when set, is a config kind that must exist for the family to
	// count as installed (VS Code is only an agent with Copilot's agent
	// extension).
	needs string
}

// Config kinds: how a file is read.
const (
	kindPresence     = "presence"    // its existence is the evidence
	kindMCPServers   = "mcp-servers" // JSON with an "mcpServers" object
	kindClaudeJSON   = "claude-json" // ~/.claude.json: mcpServers at the top and per project
	kindVSCodeMCP    = "vscode-mcp"  // JSONC with a "servers" object
	kindVSCodeSet    = "vscode-settings"
	kindCodexTOML    = "codex-toml" // TOML with [mcp_servers.NAME] tables
	kindExtension    = "extension"  // a VS Code extension folder: name-version
	kindAppInfoPlist = "app-plist"  // a macOS app's Info.plist: the version
)

type configSpec struct {
	path string
	kind string
	// prefix, for kindExtension: the folder's name before the version.
	prefix string
}

// appSupport returns the per-user application settings folder.
func appSupport(goos, home string) string {
	switch goos {
	case "darwin":
		return filepath.Join(home, "Library", "Application Support")
	case "windows":
		return filepath.Join(home, "AppData", "Roaming")
	}
	return filepath.Join(home, ".config")
}

func vscodeUser(goos, home string) string {
	return filepath.Join(appSupport(goos, home), "Code", "User")
}

func extensions(home, prefix string) configSpec {
	return configSpec{path: filepath.Join(home, ".vscode", "extensions"), kind: kindExtension, prefix: prefix}
}

// Families lists the agents agentwatch recognizes.
var Families = []Family{
	{
		ID: "claude-code", Name: "Claude Code", Vendor: "Anthropic",
		exes: []string{"claude"}, args: []string{"@anthropic-ai/claude-code", "claude-code/cli.js"},
		configs: func(goos, home string) []configSpec {
			return []configSpec{
				{path: filepath.Join(home, ".claude", "settings.json"), kind: kindPresence},
				{path: filepath.Join(home, ".claude", "settings.local.json"), kind: kindPresence},
				{path: filepath.Join(home, ".claude.json"), kind: kindClaudeJSON},
				{path: filepath.Join(home, ".claude", "projects"), kind: kindPresence},
			}
		},
	},
	{
		ID: "claude-desktop", Name: "Claude Desktop", Vendor: "Anthropic",
		exes: []string{"claude"}, args: []string{"Claude.app/Contents/MacOS/Claude", `\AnthropicClaude\`},
		configs: func(goos, home string) []configSpec {
			specs := []configSpec{{path: filepath.Join(appSupport(goos, home), "Claude", "claude_desktop_config.json"), kind: kindMCPServers}}
			if goos == "darwin" {
				specs = append(specs, configSpec{path: "/Applications/Claude.app/Contents/Info.plist", kind: kindAppInfoPlist})
			}
			return specs
		},
	},
	{
		ID: "cursor", Name: "Cursor", Vendor: "Anysphere",
		exes: []string{"cursor", "cursor-agent"}, args: []string{"Cursor.app/Contents/MacOS/Cursor"},
		configs: func(goos, home string) []configSpec {
			specs := []configSpec{
				{path: filepath.Join(home, ".cursor", "mcp.json"), kind: kindMCPServers},
				{path: filepath.Join(home, ".cursor", "cli-config.json"), kind: kindPresence},
				{path: filepath.Join(home, ".cursor"), kind: kindPresence},
			}
			if goos == "darwin" {
				specs = append(specs, configSpec{path: "/Applications/Cursor.app/Contents/Info.plist", kind: kindAppInfoPlist})
			}
			return specs
		},
	},
	{
		ID: "vscode-copilot", Name: "VS Code with GitHub Copilot", Vendor: "Microsoft / GitHub",
		exes: []string{"code", "electron"}, args: []string{"Visual Studio Code.app"},
		needs: kindExtension,
		configs: func(goos, home string) []configSpec {
			return []configSpec{
				extensions(home, "github.copilot-chat-"),
				{path: filepath.Join(vscodeUser(goos, home), "mcp.json"), kind: kindVSCodeMCP},
				{path: filepath.Join(vscodeUser(goos, home), "settings.json"), kind: kindVSCodeSet},
			}
		},
	},
	{
		ID: "codex", Name: "OpenAI Codex CLI", Vendor: "OpenAI",
		exes: []string{"codex"}, args: []string{"@openai/codex"},
		configs: func(goos, home string) []configSpec {
			return []configSpec{
				{path: filepath.Join(home, ".codex", "config.toml"), kind: kindCodexTOML},
				{path: filepath.Join(home, ".codex"), kind: kindPresence},
			}
		},
	},
	{
		ID: "gemini-cli", Name: "Gemini CLI", Vendor: "Google",
		exes: []string{"gemini"}, args: []string{"@google/gemini-cli"},
		configs: func(goos, home string) []configSpec {
			return []configSpec{{path: filepath.Join(home, ".gemini", "settings.json"), kind: kindMCPServers}}
		},
	},
	{
		ID: "windsurf", Name: "Windsurf", Vendor: "Windsurf",
		exes: []string{"windsurf"}, args: []string{"Windsurf.app/Contents/MacOS"},
		configs: func(goos, home string) []configSpec {
			return []configSpec{{path: filepath.Join(home, ".codeium", "windsurf", "mcp_config.json"), kind: kindMCPServers}}
		},
	},
	{
		ID: "aider", Name: "Aider", Vendor: "Aider (open source)",
		exes: []string{"aider"}, args: []string{"/aider ", "-m aider", "aider-chat"},
		configs: func(goos, home string) []configSpec {
			return []configSpec{{path: filepath.Join(home, ".aider.conf.yml"), kind: kindPresence}}
		},
	},
	{
		ID: "continue", Name: "Continue", Vendor: "Continue (open source)",
		configs: func(goos, home string) []configSpec {
			return []configSpec{
				{path: filepath.Join(home, ".continue", "config.json"), kind: kindPresence},
				{path: filepath.Join(home, ".continue", "config.yaml"), kind: kindPresence},
				extensions(home, "continue.continue-"),
			}
		},
	},
}

// FamilyByID returns a built-in family.
func FamilyByID(id string) (Family, bool) { return familyIn(Families, id) }

func familyIn(fams []Family, id string) (Family, bool) {
	for _, f := range fams {
		if f.ID == id {
			return f, true
		}
	}
	return Family{}, false
}

// matchProcess returns the family a process belongs to, or "". The
// command line is used here and never kept.
func matchProcess(exe, cmdline string) string { return matchIn(Families, exe, cmdline) }

func matchIn(fams []Family, exe, cmdline string) string {
	base := strings.ToLower(strings.TrimSuffix(filepath.Base(strings.ReplaceAll(exe, `\`, "/")), ".exe"))
	// Specific command-line markers first: Claude Desktop and Claude Code
	// share the name "claude".
	for _, f := range fams {
		for _, a := range f.args {
			if strings.Contains(cmdline, a) {
				return f.ID
			}
		}
	}
	for _, f := range fams {
		for _, e := range f.exes {
			if base == e && e != "electron" {
				return f.ID
			}
		}
	}
	return ""
}
