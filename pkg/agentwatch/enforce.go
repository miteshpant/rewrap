// SPDX-License-Identifier: FSL-1.1-ALv2

package agentwatch

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Prevention: from a policy's protected paths, the settings each agent
// family enforces itself, for an administrator to deploy with MDM or
// configuration management. Rewrap writes these files; it does not install
// them.

// Enforcement is the settings for one agent family.
type Enforcement struct {
	Family string `json:"family"`
	Name   string `json:"name"`
	// File is the settings file to deploy, and where it goes on each
	// operating system.
	File     string            `json:"file"`
	Where    map[string]string `json:"where"`
	Content  string            `json:"content"`
	Strength string            `json:"strength"` // blocks, asks or limits
	// Limits says what the agent's own controls cannot do.
	Limits string `json:"limits"`
}

// EnforceFamilies are the families settings can be generated for.
var EnforceFamilies = []string{"claude-code", "cursor", "vscode-copilot", "codex", "gemini-cli"}

// checkPattern refuses protected paths that would break or widen a rule:
// rule syntax characters, line breaks, and patterns that cover everything.
func checkPattern(p string) error {
	switch {
	case p == "" || strings.ContainsAny(p, "()\n\r\"\x00\\"):
		// A backslash is an escape in agents' gitignore-style rules: paths use
		// forward slashes, on Windows too.
		return fmt.Errorf("protected path %q has characters that cannot go in an agent's rule (write paths with forward slashes)", p)
	case p == "/**" || p == "**" || p == "~/**" || p == "/" || p == "~" || coversEverything(p):
		return fmt.Errorf("protected path %q would deny everything", p)
	case hasDrive(p) && strings.Trim(p[3:], "*") == "":
		return fmt.Errorf("protected path %q would deny a whole drive", p)
	case !strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "~/") && !strings.HasPrefix(p, "**/") && !hasDrive(p):
		return fmt.Errorf("protected path %q must start with /, ~/, **/ or a drive (C:/)", p)
	}
	return nil
}

// coversEverything reports a pattern made only of wildcards, slashes and
// dots below a root (**/*, /*, ~/*, **/*.*, C:/**/*): it matches every
// file, or every file of the home or a drive.
func coversEverything(p string) bool {
	core := p
	if hasDrive(core) {
		core = core[3:]
	}
	core = strings.TrimPrefix(core, "~/")
	rest := strings.Trim(core, "*/")
	return rest == "" || rest == "." || rest == ".*"
}

// claudePath writes a protected path the way Claude Code's rules read
// paths: //abs for an absolute path, ~/ for the home, **/ anywhere.
func claudePath(p string) string {
	if strings.HasPrefix(p, "/") || hasDrive(p) {
		return "/" + posixDrive(p) // C:/keys/** is //c/keys/**
	}
	return p
}

// Enforce returns the settings for a family from the policy's protected
// paths.
func Enforce(p Policy, family string) (*Enforcement, error) {
	if len(p.ProtectedPaths) == 0 {
		return nil, errors.New("the policy has no protected_paths")
	}
	paths := append([]string(nil), p.ProtectedPaths...)
	sort.Strings(paths)
	for _, pp := range paths {
		if err := checkPattern(pp); err != nil {
			return nil, err
		}
	}
	switch family {
	case "claude-code":
		var deny []string
		for _, pp := range paths {
			deny = append(deny, "Read("+claudePath(pp)+")", "Edit("+claudePath(pp)+")")
		}
		doc := map[string]any{"permissions": map[string]any{"deny": deny, "disableBypassPermissionsMode": "disable"}}
		b, _ := json.MarshalIndent(doc, "", "  ")
		return &Enforcement{Family: family, Name: "Claude Code", File: "managed-settings.json", Content: string(b) + "\n", Strength: "blocks",
			Where: map[string]string{
				"darwin":  "/Library/Application Support/ClaudeCode/managed-settings.json",
				"linux":   "/etc/claude-code/managed-settings.json",
				"windows": `C:\Program Files\ClaudeCode\managed-settings.json`,
			},
			Limits: "Read and Edit are refused on the protected paths and bypass mode is turned off, for every user, and users cannot override managed settings. A shell command that names the file (cat, cp) is not covered by a path rule: keep shell commands on approval (not bypass, and no allow rule for every Bash command), and watch the logs and alerts for them. Agentwatch keeps counting the keys in an agent's reach while it can run any shell command without asking."}, nil
	case "cursor":
		var deny []string
		for _, pp := range paths {
			deny = append(deny, "Read("+pp+")", "Write("+pp+")")
		}
		b, _ := json.MarshalIndent(map[string]any{"permissions": map[string]any{"deny": deny}}, "", "  ")
		return &Enforcement{Family: family, Name: "Cursor", File: "cli-config.json", Content: string(b) + "\n", Strength: "blocks",
			Where:  map[string]string{"all": "~/.cursor/cli-config.json (each user; merge with the user's own allow rules)"},
			Limits: "Applies to Cursor's command-line agent. The editor's own agent keeps its auto-run setting inside the app: set it to ask before running tools. A user can edit their own file: re-check it with rewrap-agentwatch."}, nil
	case "vscode-copilot":
		b, _ := json.MarshalIndent(map[string]any{"chat.tools.autoApprove": false, "chat.tools.global.autoApprove": false}, "", "  ")
		return &Enforcement{Family: family, Name: "VS Code with GitHub Copilot", File: "settings.json", Content: string(b) + "\n", Strength: "asks",
			Where:  map[string]string{"all": "user or workspace settings, or an organization policy for GitHub Copilot"},
			Limits: "VS Code has no per-path deny: these settings make every tool ask first, so a person sees each read of a protected file before it happens."}, nil
	case "codex":
		toml := "# Codex: a sandbox that cannot write outside the project or reach the network; it asks before leaving it.\n# Commands inside the sandbox run without asking and can still read any file its user can.\napproval_policy = \"on-request\"\nsandbox_mode = \"workspace-write\"\n\n[sandbox_workspace_write]\nnetwork_access = false\n"
		var note []string
		for _, pp := range paths {
			note = append(note, strconv.Quote(pp))
		}
		toml += "\n# Protected paths (Codex cannot deny reading them; watch alerts): " + strings.Join(note, ", ") + "\n"
		return &Enforcement{Family: family, Name: "OpenAI Codex CLI", File: "config.toml", Content: toml, Strength: "limits",
			Where:  map[string]string{"all": "~/.codex/config.toml (each user)"},
			Limits: "Codex's sandbox limits writes and network, not reads: it cannot be told to never read a path, and commands inside the sandbox run without asking, so it can still read the protected paths (watch the logs and alerts). Approval on request means Codex asks before leaving the sandbox, not before each command. A user's own profile or a start flag (codex --profile, -a never, --yolo) can override this file: re-check with rewrap-agentwatch."}, nil
	case "gemini-cli":
		b, _ := json.MarshalIndent(map[string]any{"tools": map[string]any{"sandbox": true}}, "", "  ")
		return &Enforcement{Family: family, Name: "Gemini CLI", File: "settings.json", Content: string(b) + "\n", Strength: "limits",
			Where:  map[string]string{"all": "~/.gemini/settings.json (each user), or the system settings file"},
			Limits: "Gemini CLI has no per-path deny for reads; a sandbox limits what its commands can reach. Do not start it with --yolo."}, nil
	}
	return nil, fmt.Errorf("no settings for agent family %q (one of %s)", family, strings.Join(EnforceFamilies, ", "))
}
