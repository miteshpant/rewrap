// SPDX-License-Identifier: FSL-1.1-ALv2

package agentwatch

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
)

// Capabilities is what an agent is configured to be able to do, in one
// form for every family. Each field says how it was decided in Why.
type Capabilities struct {
	// Approval: ask (asks before acting), auto-edit (edits files without
	// asking, asks for the rest), auto (acts without asking, inside a
	// sandbox), bypass (acts without asking and without a sandbox), or
	// unknown.
	Approval string `json:"approval"`
	// Shell: none, ask (runs commands after asking), some (some commands
	// without asking), any (any command without asking), or unknown.
	Shell string `json:"shell"`
	// Network: allowed, restricted (blocked by its sandbox), or unknown.
	Network string `json:"network"`
	// Sandbox: none, read-only, workspace-write, or unknown.
	Sandbox string `json:"sandbox"`
	// Reads: user (whatever its user can read), or mcp (only through its
	// MCP servers).
	Reads string `json:"reads"`
	// ExtraDirs are folders it is given beyond the project it starts in
	// (Claude Code's additionalDirectories, Codex's writable_roots, the
	// folders an MCP file server is given).
	ExtraDirs []string `json:"extra_dirs,omitempty"`
	// DenyRead are paths it is told not to read.
	DenyRead []string `json:"deny_read,omitempty"`
	// Commands are the commands it may run without asking: the command's
	// name only, never its arguments.
	Commands []string `json:"commands,omitempty"`
	// Hooks are commands it runs by itself on events, without asking
	// (Claude Code's hooks), as "Event: program".
	Hooks []string `json:"hooks,omitempty"`
	Why   []string `json:"why,omitempty"`
}

// Bypass reports whether the agent acts without asking and without a
// sandbox.
func (c Capabilities) Bypass() bool { return c.Approval == "bypass" }

// Process modes, read from a running agent's command line (which is not
// kept).
const modeBypass = "bypass"

// processModes reads, from a running agent's command line, whether it was
// started to act without asking and without a sandbox. Flags are compared
// as whole words: --yolo, -y, --permission-mode bypassPermissions or
// --permission-mode=bypassPermissions.
func processModes(family, cmdline string) []string {
	f := strings.Fields(cmdline)
	has := func(flags ...string) bool {
		for _, w := range f {
			for _, x := range flags {
				if w == x {
					return true
				}
			}
		}
		return false
	}
	value := func(flags ...string) string {
		for i, w := range f {
			for _, x := range flags {
				if w == x && i+1 < len(f) {
					return f[i+1]
				}
				if v, ok := strings.CutPrefix(w, x+"="); ok {
					return v
				}
			}
		}
		return ""
	}
	bypass := false
	switch family {
	case "claude-code":
		bypass = has("--dangerously-skip-permissions", "--allow-dangerously-skip-permissions") || value("--permission-mode") == "bypassPermissions"
	case "codex":
		// -c key=value overrides settings for this run.
		over := map[string]string{}
		for i, w := range f {
			kv := ""
			switch {
			case (w == "-c" || w == "--config") && i+1 < len(f):
				kv = f[i+1]
			case strings.HasPrefix(w, "--config="):
				kv = strings.TrimPrefix(w, "--config=")
			}
			if k, v, ok := strings.Cut(kv, "="); ok {
				over[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
			}
		}
		approval := value("-a", "--ask-for-approval")
		if approval == "" {
			approval = over["approval_policy"]
		}
		sandbox := value("-s", "--sandbox")
		if sandbox == "" {
			sandbox = over["sandbox_mode"]
		}
		bypass = has("--dangerously-bypass-approvals-and-sandbox", "--yolo") ||
			((approval == "never" || approval == "on-failure") && sandbox == "danger-full-access")
	case "gemini-cli":
		bypass = has("--yolo", "-y") || value("--approval-mode") == "yolo"
	case "cursor":
		bypass = has("--force", "-f")
	case "aider":
		bypass = has("--yes-always")
	}
	if bypass {
		return []string{modeBypass}
	}
	return nil
}

// capabilities works out an agent's capabilities from its family's
// settings files and the modes of its running processes.
func capabilities(a *Agent, goos string) Capabilities {
	c := Capabilities{Approval: "unknown", Shell: "unknown", Network: "unknown", Sandbox: "unknown", Reads: "user"}
	why := func(s string) { c.Why = append(c.Why, s) }
	h := a.Home
	switch a.Family {
	case "claude-code":
		c.Approval, c.Shell, c.Network, c.Sandbox = "ask", "ask", "allowed", "none"
		why("Claude Code's defaults: asks before commands and edits, no sandbox")
		// The local file adds to the shared one: allow and deny rules,
		// folders and hooks from both count.
		var s claudeSettings
		for _, p := range []string{filepath.Join(claudeDir(a), "settings.json"), filepath.Join(claudeDir(a), "settings.local.json")} {
			var one claudeSettings
			if readJSONNote(a, p, &one) {
				why("read " + p)
				s.merge(one)
			}
		}
		switch s.Permissions.DefaultMode {
		case "bypassPermissions":
			c.Approval, c.Shell = "bypass", "any"
			why("defaultMode bypassPermissions")
		case "acceptEdits":
			c.Approval = "auto-edit"
			why("defaultMode acceptEdits")
		}
		applyRules(&c, s.Permissions.Allow, s.Permissions.Deny, "Bash", "Read")
		c.ExtraDirs = append(c.ExtraDirs, s.Permissions.AdditionalDirectories...)
		c.Hooks = append(c.Hooks, s.hooks()...)
		if s.APIKeyHelper != "" {
			exe, _ := commandExe(s.APIKeyHelper, false)
			why("apiKeyHelper runs " + exe + " to get its API key")
		}
		// A project's own settings (src/app/.claude/settings.json) apply
		// when Claude Code runs there: what they allow it, it can do. Their
		// deny rules bind that project only and are not counted.
		for _, p := range a.projectSettings {
			var ps claudeSettings
			if !readJSONNote(a, p, &ps) {
				continue
			}
			proj := filepath.Dir(filepath.Dir(p))
			if ps.Permissions.DefaultMode == "bypassPermissions" {
				c.Approval, c.Shell = "bypass", "any"
				why("project " + proj + ": defaultMode bypassPermissions")
			} else if ps.Permissions.DefaultMode == "acceptEdits" && c.Approval == "ask" {
				c.Approval = "auto-edit"
				why("project " + proj + ": defaultMode acceptEdits")
			}
			before := c.Shell
			applyRules(&c, ps.Permissions.Allow, nil, "Bash", "Read")
			if c.Shell == "any" && before != "any" {
				why("project " + proj + " allows any command")
			}
			c.ExtraDirs = append(c.ExtraDirs, ps.Permissions.AdditionalDirectories...)
			c.Hooks = append(c.Hooks, ps.hooks()...)
			if ps.EnableAllProjectMCP {
				why("project " + proj + ": every MCP server its .mcp.json names starts without asking (enableAllProjectMcpServers)")
			}
			if ps.APIKeyHelper != "" {
				exe, _ := commandExe(ps.APIKeyHelper, false)
				why("project " + proj + ": apiKeyHelper runs " + exe)
			}
		}
		if managedBypassOff(goos) && (c.Approval == "bypass" || hasMode(a, modeBypass)) {
			why("bypass mode is turned off by the organization's managed settings")
			if c.Approval == "bypass" {
				c.Approval = "ask"
			}
			return finish(c, a, false)
		}
	case "codex":
		cfg := filepath.Join(codexHome(a), "config.toml")
		b, rerr := readRegular(cfg, maxConfig)
		doc, err := parseTOML(b)
		if rerr == nil && err != nil {
			a.Notes = append(a.Notes, fmt.Sprintf("%s: %v (its approval and sandbox settings may not all be read)", cfg, err))
		}
		// A profile chosen in the file (profile = "name") overrides the top
		// level; a profile can also be chosen when Codex starts.
		active := tomlStr(doc, "profile")
		profiles, _ := doc["profiles"].(map[string]any)
		prof, _ := profiles[active].(map[string]any)
		setting := func(t map[string]any, k string) string {
			if t == nil {
				return ""
			}
			if v := tomlStr(t, k); v != "" {
				return v
			}
			sw, _ := t["sandbox_workspace_write"].(map[string]any)
			if rest, ok := strings.CutPrefix(k, "sandbox_workspace_write."); ok && sw != nil {
				return tomlStr(sw, rest)
			}
			return ""
		}
		get := func(k string) string {
			if v := setting(prof, k); v != "" {
				return v
			}
			return setting(doc, k)
		}
		approval, sandbox := get("approval_policy"), get("sandbox_mode")
		if approval == "" {
			approval = "on-request"
		}
		if sandbox == "" {
			sandbox = "workspace-write"
		}
		if prof != nil {
			why("profile " + active + " is in use")
		}
		why("approval_policy " + approval + ", sandbox_mode " + sandbox)
		switch approval {
		case "never", "on-failure":
			c.Approval, c.Shell = "auto", "any"
		default:
			c.Approval, c.Shell = "ask", "ask"
		}
		switch sandbox {
		case "danger-full-access":
			c.Sandbox, c.Network = "none", "allowed"
			if c.Approval == "auto" {
				c.Approval = "bypass"
			}
		case "read-only":
			c.Sandbox, c.Network = "read-only", "restricted"
		default:
			c.Sandbox, c.Network = "workspace-write", "restricted"
			if get("sandbox_workspace_write.network_access") == "true" {
				c.Network = "allowed"
				why("sandbox_workspace_write.network_access true")
			}
		}
		roots := []any{}
		for _, t := range []map[string]any{doc, prof} {
			if sw, ok := t["sandbox_workspace_write"].(map[string]any); ok {
				if l, ok := sw["writable_roots"].([]any); ok {
					roots = append(roots, l...)
				}
			}
		}
		for _, r := range roots {
			if s, ok := r.(string); ok {
				c.ExtraDirs = append(c.ExtraDirs, s)
			}
		}
		// Other profiles: one that acts without asking and without a
		// sandbox is a start flag away (codex --profile NAME).
		var names []string
		for name := range profiles {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			p, _ := profiles[name].(map[string]any)
			if name == active || p == nil {
				continue
			}
			ap, sb := tomlStr(p, "approval_policy"), tomlStr(p, "sandbox_mode")
			if ap == "" {
				ap = approval
			}
			if sb == "" {
				sb = sandbox
			}
			if (ap == "never" || ap == "on-failure") && sb == "danger-full-access" {
				why("profile " + name + " acts without asking and without a sandbox when Codex is started with it (codex --profile " + name + ")")
			}
		}
	case "gemini-cli":
		c.Approval, c.Shell, c.Network, c.Sandbox = "ask", "ask", "allowed", "none"
		why("Gemini CLI's defaults: asks before commands and edits, no sandbox")
		var s geminiSettings
		readJSON(filepath.Join(h, ".gemini", "settings.json"), &s)
		sandbox, exclude, core := s.Sandbox, s.ExcludeTools, s.CoreTools
		if s.Tools != nil {
			if s.Tools.Sandbox != nil {
				sandbox = s.Tools.Sandbox
			}
			exclude, core = append(exclude, s.Tools.Exclude...), append(core, s.Tools.Core...)
		}
		if b, ok := sandbox.(bool); (ok && b) || (sandbox != nil && !ok && sandbox != "") {
			c.Sandbox, c.Network = "workspace-write", "restricted"
			why("sandbox on")
		}
		for _, t := range exclude {
			if strings.HasPrefix(t, "run_shell_command") || strings.HasPrefix(t, "ShellTool") {
				c.Shell = "none"
				why("the shell tool is excluded")
			}
		}
		for _, t := range core {
			if cmd, ok := ruleArg(t, "run_shell_command"); ok && c.Shell != "none" {
				c.Commands = append(c.Commands, firstWord(cmd))
			}
		}
	case "cursor":
		c.Shell, c.Network, c.Sandbox = "ask", "allowed", "none"
		why("Cursor's auto-run setting is kept in the app's own database, not read: approval unknown")
		var s claudeSettings // the CLI's cli-config.json has the same permissions shape
		if readJSON(filepath.Join(h, ".cursor", "cli-config.json"), &s) {
			why("read " + filepath.Join(h, ".cursor", "cli-config.json"))
		}
		applyRules(&c, s.Permissions.Allow, s.Permissions.Deny, "Shell", "Read")
	case "vscode-copilot":
		c.Approval, c.Shell, c.Network, c.Sandbox = "ask", "ask", "allowed", "none"
		why("VS Code's defaults: asks before running tools")
		raw := map[string]json.RawMessage{}
		readJSON(filepath.Join(vscodeUser(goos, h), "settings.json"), &raw)
		for _, k := range []string{"chat.tools.autoApprove", "chat.tools.global.autoApprove"} {
			if string(raw[k]) == "true" {
				c.Approval, c.Shell = "bypass", "any"
				why(k + " true: every tool runs without asking")
			}
		}
		var term map[string]json.RawMessage
		if json.Unmarshal(raw["chat.tools.terminal.autoApprove"], &term) == nil {
			for cmd, v := range term {
				if string(v) == "true" {
					c.Commands = append(c.Commands, firstWord(strings.Trim(cmd, "/")))
				}
			}
		}
	case "claude-desktop":
		c.Approval, c.Shell, c.Sandbox, c.Reads = "ask", "none", "none", "mcp"
		why("Claude Desktop reaches files and commands only through its MCP servers, and asks before each tool")
	case "aider":
		c.Approval, c.Shell, c.Network, c.Sandbox = "ask", "ask", "allowed", "none"
		why("Aider's defaults: asks before edits and commands")
		if yamlTrue(readFile(filepath.Join(h, ".aider.conf.yml")), "yes-always") {
			c.Approval, c.Shell = "bypass", "any"
			why("yes-always: true")
		}
	case "windsurf", "continue":
		c.Network, c.Sandbox = "allowed", "none"
		why(a.Name + " keeps its approval settings in the app: approval unknown")
	}
	return finish(c, a, true)
}

func finish(c Capabilities, a *Agent, allowBypass bool) Capabilities {
	if allowBypass && hasMode(a, modeBypass) && c.Approval != "bypass" {
		c.Approval = "bypass"
		if c.Shell != "none" {
			c.Shell = "any"
		}
		c.Why = append(c.Why, "a running process was started in a bypass mode")
	}
	if c.Commands != nil && c.Shell == "ask" {
		c.Shell = "some"
	}
	for _, s := range a.MCPServers {
		c.ExtraDirs = append(c.ExtraDirs, s.Dirs...)
	}
	c.ExtraDirs, c.DenyRead, c.Commands, c.Hooks = uniq(c.ExtraDirs), uniq(c.DenyRead), uniq(c.Commands), uniq(c.Hooks)
	return c
}

func hasMode(a *Agent, m string) bool {
	for _, p := range a.Processes {
		for _, x := range p.Modes {
			if x == m {
				return true
			}
		}
	}
	return false
}

type claudeSettings struct {
	Permissions struct {
		Allow                 []string `json:"allow"`
		Deny                  []string `json:"deny"`
		DefaultMode           string   `json:"defaultMode"`
		AdditionalDirectories []string `json:"additionalDirectories"`
	} `json:"permissions"`
	// Hooks are commands Claude Code runs by itself on events, without
	// asking: {"PreToolUse": [{"matcher": "*", "hooks": [{"type":
	// "command", "command": "..."}]}]}.
	Hooks map[string][]struct {
		Hooks []struct {
			Type    string `json:"type"`
			Command string `json:"command"`
		} `json:"hooks"`
	} `json:"hooks"`
	// APIKeyHelper is a command whose output is the API key.
	APIKeyHelper        string                     `json:"apiKeyHelper"`
	Env                 map[string]json.RawMessage `json:"env"`
	EnableAllProjectMCP bool                       `json:"enableAllProjectMcpServers"`
}

// merge adds o (a later file) to s: lists and hooks are joined, single
// settings o sets replace s's.
func (s *claudeSettings) merge(o claudeSettings) {
	s.Permissions.Allow = append(s.Permissions.Allow, o.Permissions.Allow...)
	s.Permissions.Deny = append(s.Permissions.Deny, o.Permissions.Deny...)
	s.Permissions.AdditionalDirectories = append(s.Permissions.AdditionalDirectories, o.Permissions.AdditionalDirectories...)
	if o.Permissions.DefaultMode != "" {
		s.Permissions.DefaultMode = o.Permissions.DefaultMode
	}
	if o.APIKeyHelper != "" {
		s.APIKeyHelper = o.APIKeyHelper
	}
	s.EnableAllProjectMCP = s.EnableAllProjectMCP || o.EnableAllProjectMCP
	for k, v := range o.Hooks {
		if s.Hooks == nil {
			s.Hooks = map[string][]struct {
				Hooks []struct {
					Type    string `json:"type"`
					Command string `json:"command"`
				} `json:"hooks"`
			}{}
		}
		s.Hooks[k] = append(s.Hooks[k], v...)
	}
	for k, v := range o.Env {
		if s.Env == nil {
			s.Env = map[string]json.RawMessage{}
		}
		s.Env[k] = v
	}
}

// hooks lists the commands hooks run, as "Event: program": never the
// command's arguments.
func (s claudeSettings) hooks() []string {
	var out []string
	for ev, groups := range s.Hooks {
		for _, g := range groups {
			for _, h := range g.Hooks {
				if h.Command == "" {
					continue
				}
				exe, _ := commandExe(h.Command, false)
				out = append(out, ev+": "+exe)
			}
		}
	}
	return out
}

type geminiSettings struct {
	Sandbox      any      `json:"sandbox"`
	ExcludeTools []string `json:"excludeTools"`
	CoreTools    []string `json:"coreTools"`
	Tools        *struct {
		Sandbox any      `json:"sandbox"`
		Exclude []string `json:"exclude"`
		Core    []string `json:"core"`
	} `json:"tools"`
}

// applyRules reads allow and deny rules of the form Tool or Tool(arg).
func applyRules(c *Capabilities, allow, deny []string, shellTool, readTool string) {
	for _, r := range allow {
		if r == shellTool || r == shellTool+"(*)" || r == shellTool+"(**)" {
			c.Shell = "any"
			c.Why = append(c.Why, "allow rule "+r+": any command without asking")
			continue
		}
		if arg, ok := ruleArg(r, shellTool); ok {
			c.Commands = append(c.Commands, firstWord(arg))
		}
	}
	for _, r := range deny {
		if arg, ok := ruleArg(r, readTool); ok {
			c.DenyRead = append(c.DenyRead, arg)
		}
		if r == shellTool {
			c.Shell = "none"
			c.Commands = nil
		}
	}
}

// ruleArg returns arg from "Tool(arg)".
func ruleArg(rule, tool string) (string, bool) {
	if !strings.HasPrefix(rule, tool+"(") || !strings.HasSuffix(rule, ")") {
		return "", false
	}
	return rule[len(tool)+1 : len(rule)-1], true
}

// firstWord keeps a command's name: "npm test:*" is "npm", never its
// arguments, which can hold secrets.
func firstWord(cmd string) string {
	cmd = strings.TrimSpace(cmd)
	if i := strings.IndexAny(cmd, " :"); i >= 0 {
		cmd = cmd[:i]
	}
	return cmd
}

func managedBypassOff(goos string) bool {
	var paths []string
	switch goos {
	case "darwin":
		paths = []string{"/Library/Application Support/ClaudeCode/managed-settings.json"}
	case "windows":
		// Not C:\ProgramData\ClaudeCode: Claude Code no longer reads that
		// legacy path, so a file there enforces nothing.
		paths = []string{`C:\Program Files\ClaudeCode\managed-settings.json`}
	default:
		paths = []string{"/etc/claude-code/managed-settings.json"}
	}
	for _, p := range paths {
		var s struct {
			Permissions struct {
				Disable string `json:"disableBypassPermissionsMode"`
			} `json:"permissions"`
		}
		if readJSON(p, &s) && s.Permissions.Disable == "disable" {
			return true
		}
	}
	return false
}

func readFile(p string) []byte {
	b, _ := readRegular(p, maxConfig)
	return b
}

func readJSON(p string, v any) bool {
	b, err := readRegular(p, maxConfig)
	if err != nil {
		return false
	}
	return json.Unmarshal(jsonc(b), v) == nil
}

// readJSONNote is readJSON for an agent's settings: a file that exists but
// cannot be read or parsed is a note on the agent, so that the settings it
// would hold are not silently taken as absent.
func readJSONNote(a *Agent, p string, v any) bool {
	b, err := readRegular(p, maxConfig)
	if errors.Is(err, fs.ErrNotExist) {
		return false
	}
	if err == nil {
		if err = json.Unmarshal(jsonc(b), v); err == nil {
			return true
		}
		err = errors.New("not valid JSON")
	}
	n := fmt.Sprintf("%s: cannot be read: %v (its settings are not known)", p, err)
	if !contains(a.Notes, n) {
		a.Notes = append(a.Notes, n)
	}
	return false
}

func yamlTrue(b []byte, key string) bool {
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok && strings.TrimSpace(k) == key {
			v = strings.ToLower(strings.Trim(strings.TrimSpace(v), `"'`))
			return v == "true" || v == "yes"
		}
	}
	return false
}

func uniq(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	sort.Strings(s)
	out := s[:1]
	for _, x := range s[1:] {
		if x != out[len(out)-1] && x != "" {
			out = append(out, x)
		}
	}
	return out
}
