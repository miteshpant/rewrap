// SPDX-License-Identifier: FSL-1.1-ALv2

package agentwatch

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// MCPConfig is an MCP configuration found outside the folders of the
// agents agentwatch knows: a project's .mcp.json, a repository's
// .cursor/mcp.json, a tool's own mcp file. Files that belong to a known
// agent (a project's .cursor/mcp.json to Cursor) are added to that agent
// instead, so its policy applies.
type MCPConfig struct {
	Path        string       `json:"path"`
	User        string       `json:"user"`
	Servers     []MCPServer  `json:"servers"`
	Credentials []Credential `json:"plaintext_credentials,omitempty"`
	Violations  []Violation  `json:"violations,omitempty"`
}

// Sweep limits: a home can hold millions of files.
const (
	sweepDepth    = 12
	sweepMaxFiles = 300_000
	sweepMaxSize  = 1 << 20
	sweepBudget   = 20 * time.Second
)

// mcpFileName are the file names that hold MCP configurations.
var mcpFileName = regexp.MustCompile(`(?i)^(\.?mcp(_config|_settings|-config|-settings)?\.json|.*[._-]mcp\.json|claude_desktop_config\.json)$`)

// sweepSkip are folders never worth walking: dependencies, caches,
// version control, virtual environments, application bundles.
var sweepSkip = map[string]bool{
	"node_modules": true, ".git": true, ".hg": true, ".svn": true, ".cache": true, ".npm": true, ".yarn": true, ".pnpm-store": true,
	".cargo": true, ".rustup": true, ".gradle": true, ".m2": true, ".venv": true, "venv": true, "__pycache__": true, ".tox": true,
	"Caches": true, "Containers": true, "Group Containers": true, "Photos Library.photoslibrary": true, "Music": true, "Movies": true, "Pictures": true,
	".Trash": true, "Trash": true, ".terraform": true,
}

// sweepSkipPaths are folders, relative to the home, never worth walking.
// (Folders named build, dist, target, vendor or Local elsewhere are
// walked: a project's MCP configuration can sit in any of them.)
var sweepSkipPaths = map[string]bool{"go/pkg": true, "AppData/Local": true, "Library/Caches": true, "Library/Containers": true}

// sweepFile names how a file the sweep finds is read: "mcp" (a JSON MCP
// configuration), "codex" (a project's .codex/config.toml),
// "claude-settings" (a project's .claude/settings.json or
// settings.local.json), or "".
func sweepFile(p string) string {
	name, parent := filepath.Base(p), filepath.Base(filepath.Dir(p))
	switch {
	case mcpFileName.MatchString(name):
		return "mcp"
	case parent == ".claude" && (name == "settings.json" || name == "settings.local.json"):
		return "claude-settings"
	case parent == ".codex" && name == "config.toml":
		return "codex"
	case (parent == ".gemini" || parent == ".vscode") && name == "settings.json":
		return "mcp" // Gemini's mcpServers, VS Code's "mcp": {"servers"}
	}
	return ""
}

// sweep walks a home for MCP configurations the family readers did not
// read, and adds each to the agent it belongs to or to the report.
func sweep(rep *Report, agents map[string]*Agent, h Home, goos string, now func() time.Time) {
	read := map[string]bool{}
	for _, a := range agents {
		for _, c := range a.Configs {
			read[filepath.Clean(c)] = true
		}
	}
	deadline := now().Add(sweepBudget)
	files := 0
	truncated, deep := false, false
	root := filepath.Clean(h.Path)
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() && p != root {
				return fs.SkipDir
			}
			return nil
		}
		if files++; files > sweepMaxFiles || now().After(deadline) {
			truncated = true
			return fs.SkipAll
		}
		if d.IsDir() {
			if p == root {
				return nil
			}
			rel, _ := filepath.Rel(root, p)
			if sweepSkip[d.Name()] || sweepSkipPaths[filepath.ToSlash(rel)] {
				return fs.SkipDir
			}
			if strings.Count(filepath.ToSlash(rel), "/") >= sweepDepth {
				deep = true
				return fs.SkipDir
			}
			return nil
		}
		kind := sweepFile(p)
		if d.Type()&fs.ModeSymlink != 0 || kind == "" || read[p] {
			return nil
		}
		fi, err := d.Info()
		if err != nil || fi.Size() > sweepMaxSize {
			if err == nil {
				rep.Notes = append(rep.Notes, p+": larger than the sweep reads; MCP servers in it are not listed")
			}
			return nil
		}
		if kind == "claude-settings" {
			// A project's own Claude Code settings: what they allow is read
			// with the agent's capabilities.
			if a := agents["claude-code|"+h.User]; a != nil {
				a.Configs = append(a.Configs, p)
				a.projectSettings = append(a.projectSettings, p)
			}
			return nil
		}
		b, err := readRegular(p, sweepMaxSize)
		if err != nil {
			return nil
		}
		var servers []MCPServer
		var scope string
		if kind == "codex" {
			servers, _ = codexTOML(b, p)
			scope = filepath.Dir(filepath.Dir(p))
		} else {
			if !json.Valid(jsonc(b)) {
				rep.Notes = append(rep.Notes, p+": not valid JSON; MCP servers in it are not listed")
				return nil
			}
			servers, scope = parseAnyMCP(b, p)
		}
		if len(servers) == 0 {
			return nil
		}
		for i := range servers {
			servers[i].Scope = scope
		}
		if fam := ownerFamily(p, root); fam != "" {
			if a := agents[fam+"|"+h.User]; a != nil {
				a.Configs = append(a.Configs, p)
				a.MCPServers = append(a.MCPServers, servers...)
				return nil
			}
		}
		c := MCPConfig{Path: p, User: h.User, Servers: servers}
		for _, s := range servers {
			for _, k := range s.plaintext {
				c.Credentials = append(c.Credentials, Credential{Config: p, Server: s.Name, Key: k})
			}
		}
		sort.Slice(c.Servers, func(i, j int) bool { return c.Servers[i].Name < c.Servers[j].Name })
		rep.MCPConfigs = append(rep.MCPConfigs, c)
		return nil
	})
	if truncated {
		rep.Notes = append(rep.Notes, "the MCP sweep of "+root+" stopped early (very large home); some MCP configurations may not be listed")
	}
	if deep {
		rep.Notes = append(rep.Notes, fmt.Sprintf("the MCP sweep of %s did not look in folders more than %d levels deep; MCP configurations there are not listed", root, sweepDepth))
	}
}

// parseAnyMCP reads servers from the shapes MCP clients use: "mcpServers"
// (Claude, Cursor, Gemini, Windsurf), "servers" (VS Code) or "mcp":
// {"servers"}. It returns the project folder the file configures, when the
// file sits in one.
func parseAnyMCP(b []byte, path string) ([]MCPServer, string) {
	var doc map[string]json.RawMessage
	if json.Unmarshal(jsonc(b), &doc) != nil {
		return nil, ""
	}
	var servers []MCPServer
	for _, k := range []string{"mcpServers", "servers"} {
		if s, err := serversIn(doc[k], path, ""); err == nil {
			servers = append(servers, s...)
		}
	}
	var mcp map[string]json.RawMessage
	if json.Unmarshal(doc["mcp"], &mcp) == nil {
		if s, err := serversIn(mcp["servers"], path, ""); err == nil {
			servers = append(servers, s...)
		}
	}
	dir := filepath.Dir(path)
	switch filepath.Base(dir) {
	case ".cursor", ".vscode", ".gemini", ".claude":
		dir = filepath.Dir(dir)
	}
	return servers, dir
}

// ownerFamily names the known agent a project-level MCP file belongs to.
func ownerFamily(p, home string) string {
	parent := filepath.Base(filepath.Dir(p))
	name := filepath.Base(p)
	switch {
	case name == ".mcp.json":
		return "claude-code" // Claude Code's project-scoped servers
	case parent == ".cursor" && name == "mcp.json":
		return "cursor"
	case parent == ".vscode" && name == "mcp.json":
		return "vscode-copilot"
	case parent == ".gemini":
		return "gemini-cli"
	case parent == ".codex":
		return "codex"
	case parent == ".vscode" && name == "settings.json":
		return "vscode-copilot"
	}
	return ""
}
