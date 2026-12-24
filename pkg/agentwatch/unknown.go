// SPDX-License-Identifier: FSL-1.1-ALv2

package agentwatch

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

// UnknownAgent is a running process that looks like an AI agent
// agentwatch does not recognize: an MCP server no known agent started, an
// agent tool not yet modelled, or a program holding an AI provider's API
// key. Classify it with a families file, or ignore it in the policy.
type UnknownAgent struct {
	PID  int    `json:"pid"`
	User string `json:"user"`
	Exe  string `json:"exe"`
	// Signals say why it was reported: "mcp-server", "agent-tool:goose",
	// "ai-api-key:OPENAI_API_KEY". Names only, never values.
	Signals    []string    `json:"signals"`
	Violations []Violation `json:"violations,omitempty"`
}

// AmbientKey is an AI provider's API key exported in a user's shell, so
// that every program the user starts can read it.
type AmbientKey struct {
	User string `json:"user"`
	Name string `json:"name"`
	// Processes is how many of the user's processes hold it.
	Processes int `json:"processes"`
}

// mcpServerMarkers identify an MCP server on a command line.
var mcpServerMarkers = []string{"@modelcontextprotocol/", "mcp-server", "mcp_server", "server-mcp", "fastmcp", "mcp-proxy", "mcp-remote"}

// agentTools are AI coding agents that agentwatch does not yet read the
// settings of, recognized by their executable.
var agentTools = map[string]string{
	"goose": "Goose", "opencode": "OpenCode", "openhands": "OpenHands", "gpt-engineer": "gpt-engineer", "gpte": "gpt-engineer",
	"plandex": "Plandex", "qwen": "Qwen Code", "cline": "Cline CLI", "amp": "Amp", "crush": "Crush", "kiro": "Kiro", "auggie": "Augment CLI",
}

// aiKeyNames are environment variables that hold an AI provider's key.
var aiKeyNames = map[string]bool{
	"ANTHROPIC_API_KEY": true, "OPENAI_API_KEY": true, "AZURE_OPENAI_API_KEY": true, "GEMINI_API_KEY": true, "MISTRAL_API_KEY": true,
	"GROQ_API_KEY": true, "OPENROUTER_API_KEY": true, "DEEPSEEK_API_KEY": true, "COHERE_API_KEY": true, "XAI_API_KEY": true,
	"TOGETHER_API_KEY": true, "FIREWORKS_API_KEY": true, "PERPLEXITY_API_KEY": true, "HF_TOKEN": true, "HUGGINGFACE_API_KEY": true,
}

// notAgents never count: shells, terminals, editors and system programs
// inherit a user's environment without using it.
var notAgents = map[string]bool{
	"bash": true, "zsh": true, "sh": true, "fish": true, "dash": true, "ksh": true, "tcsh": true, "login": true, "sshd": true, "su": true, "sudo": true,
	"tmux": true, "screen": true, "ssh": true, "ssh-agent": true, "gpg-agent": true, "systemd": true, "dbus-daemon": true, "launchd": true,
	"ps": true, "top": true, "htop": true, "less": true, "more": true, "man": true, "vim": true, "nvim": true, "vi": true, "emacs": true, "nano": true,
	"git": true, "make": true, "env": true, "sleep": true, "cat": true, "tail": true, "watch": true, "rewrap-agentwatch": true, "rewrap": true, "rewrap-agent": true,
	"terminal": true, "iterm2": true, "alacritty": true, "kitty": true, "wezterm": true, "ghostty": true, "gnome-terminal-server": true,
}

// ambientShare: a key held by at least this share of a user's processes
// (and at least ambientMin of them) was exported in their shell, and alone
// marks nothing.
const (
	ambientShare = 0.5
	ambientMin   = 4
)

// unknownAgents finds the running processes that look like AI agents.
// known are the PIDs of recognized agents; their children (the MCP servers
// a known agent starts) are expected and not reported.
func unknownAgents(procs []RawProcess, known map[int]bool, users map[string]bool) ([]UnknownAgent, []AmbientKey) {
	// Ambient keys: count, per user, how many processes hold each key.
	total := map[string]int{}
	holding := map[string]map[string]int{}
	for _, p := range procs {
		total[p.User]++
		for _, n := range p.EnvNames {
			if aiKeyNames[n] {
				if holding[p.User] == nil {
					holding[p.User] = map[string]int{}
				}
				holding[p.User][n]++
			}
		}
	}
	ambient := map[string]bool{}
	var amb []AmbientKey
	for u, keys := range holding {
		for n, c := range keys {
			if c >= ambientMin && float64(c) >= ambientShare*float64(total[u]) {
				ambient[u+"|"+n] = true
				if users[u] {
					amb = append(amb, AmbientKey{User: u, Name: n, Processes: c})
				}
			}
		}
	}
	// A process whose ancestor is a known agent belongs to that agent.
	parent := map[int]int{}
	for _, p := range procs {
		parent[p.PID] = p.PPID
	}
	underKnown := func(pid int) bool {
		for i, q := 0, parent[pid]; i < 64 && q > 1; i, q = i+1, parent[q] {
			if known[q] {
				return true
			}
		}
		return false
	}
	var out []UnknownAgent
	for _, p := range procs {
		if known[p.PID] || !users[p.User] {
			continue
		}
		base := strings.ToLower(strings.TrimSuffix(filepath.Base(strings.ReplaceAll(p.Exe, `\`, "/")), ".exe"))
		if notAgents[base] {
			continue
		}
		var sig []string
		if name, ok := agentTools[base]; ok {
			sig = append(sig, "agent-tool:"+name)
		}
		for _, m := range mcpServerMarkers {
			if strings.Contains(p.Cmdline, m) {
				sig = append(sig, "mcp-server")
				break
			}
		}
		for _, n := range p.EnvNames {
			if aiKeyNames[n] && !ambient[p.User+"|"+n] {
				sig = append(sig, "ai-api-key:"+n)
			}
		}
		if len(sig) == 0 || underKnown(p.PID) {
			continue
		}
		sort.Strings(sig)
		out = append(out, UnknownAgent{PID: p.PID, User: p.User, Exe: p.Exe, Signals: sig})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	sort.Slice(amb, func(i, j int) bool {
		if amb[i].User != amb[j].User {
			return amb[i].User < amb[j].User
		}
		return amb[i].Name < amb[j].Name
	})
	return out, amb
}

// envNames reads the names, never the values, of a process's environment
// variables, where the system allows it (Linux; another user's processes
// only as an administrator).
func envNames(pid int) []string {
	if runtime.GOOS != "linux" {
		return nil
	}
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/environ")
	if err != nil {
		return nil
	}
	var names []string
	for _, kv := range bytes.Split(b, []byte{0}) {
		if i := bytes.IndexByte(kv, '='); i > 0 {
			if n := string(kv[:i]); aiKeyNames[n] {
				names = append(names, n) // only the names that matter are kept
			}
		}
	}
	return names
}
