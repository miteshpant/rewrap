// SPDX-License-Identifier: FSL-1.1-ALv2

package agentwatch

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// redacted stands for a value that looked like a credential and was not
// kept.
const redacted = "[redacted]"

// looksSecret reports whether s is in a known token shape or is a URL with
// a password or token in it: such text is never kept, wherever it was
// written (a server's name, an environment variable's name).
func looksSecret(s string) bool {
	s = strings.TrimSpace(s)
	return s != "" && (secretValue.MatchString(s) || urlSecret.MatchString(s) || urlPathSecret(s))
}

var assignWord = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// commandExe returns the program an MCP server's "command" runs, without
// anything else written into it: "env GITHUB_TOKEN=ghp_... npx" runs npx,
// and the other words are returned apart, to be checked and dropped. With
// stat, a command that names an existing file whose path has spaces in it
// is kept whole.
func commandExe(cmd string, stat bool) (string, []string) {
	cmd = strings.TrimSpace(cmd)
	f := strings.Fields(cmd)
	if len(f) <= 1 {
		if looksSecret(cmd) {
			return redacted, f
		}
		return cmd, nil
	}
	if stat && filepath.IsAbs(cmd) {
		if fi, err := os.Stat(cmd); err == nil && !fi.IsDir() {
			return cmd, nil
		}
	}
	// macOS applications: /Applications/My App.app/Contents/MacOS/x
	if i := strings.Index(cmd, ".app/Contents/MacOS/"); i >= 0 {
		exe := exeOf(cmd)
		return exe, strings.Fields(strings.TrimPrefix(cmd, exe))
	}
	i := 0
	for i < len(f) && assignWord.MatchString(f[i]) {
		i++ // VAR=value npx
	}
	if i < len(f) && strings.TrimSuffix(filepath.Base(f[i]), ".exe") == "env" {
		i++
		for i < len(f) && (strings.HasPrefix(f[i], "-") || assignWord.MatchString(f[i])) {
			i++
		}
	}
	if i >= len(f) {
		return "", f
	}
	exe := f[i]
	extra := append(append([]string(nil), f[:i]...), f[i+1:]...)
	if looksSecret(exe) {
		exe = redacted
	}
	return exe, extra
}

// plaintextAssign reports whether one of the words is NAME=VALUE with a
// credential written out as the value.
func plaintextAssign(words []string) bool {
	for _, w := range words {
		if k, v, ok := strings.Cut(w, "="); ok && assignWord.MatchString(w) && isPlaintext(k, v) {
			return true
		}
	}
	return false
}

func rawArgs(words []string) []json.RawMessage {
	out := make([]json.RawMessage, len(words))
	for i, w := range words {
		out[i] = jsonString(w)
	}
	return out
}

// redactServer drops from a server, as reported by any version of
// agentwatch, what could be a credential: words of the command besides the
// program, and names in a token's shape. The control plane applies it to
// every report it stores, so that reports from older agents are cleaned
// too.
func redactServer(s *MCPServer) {
	if s.Command != "" {
		exe, _ := commandExe(s.Command, false)
		if exe != s.Command {
			s.Command = exe
		}
	}
	if looksSecret(s.Name) {
		s.Name = redacted
	}
	if looksSecret(s.Package) {
		s.Package = redacted
	}
	for i, k := range s.EnvKeys {
		if looksSecret(k) {
			s.EnvKeys[i] = redacted
		}
	}
}

// Redact removes from a report anything an older agentwatch kept that
// could be a credential (an MCP server's whole command line, a server
// named with a token). Reports made by this version are already clean.
func (r *Report) Redact() {
	for i := range r.Agents {
		a := &r.Agents[i]
		for j := range a.MCPServers {
			redactServer(&a.MCPServers[j])
		}
		for j := range a.Credentials {
			redactCredential(&a.Credentials[j])
		}
	}
	for i := range r.MCPConfigs {
		c := &r.MCPConfigs[i]
		for j := range c.Servers {
			redactServer(&c.Servers[j])
		}
		for j := range c.Credentials {
			redactCredential(&c.Credentials[j])
		}
	}
}

func redactCredential(c *Credential) {
	if looksSecret(c.Server) {
		c.Server = redacted
	}
	if looksSecret(c.Key) {
		c.Key = redacted
	}
}

// launchers run whatever their arguments name: allowing "npx" would allow
// every package on npm.
var launchers = map[string]bool{
	"npx": true, "pnpx": true, "bunx": true, "uvx": true, "pipx": true, "uv": true, "npm": true, "pnpm": true, "yarn": true, "bun": true,
	"deno": true, "node": true, "python": true, "python3": true, "docker": true, "podman": true, "sh": true, "bash": true, "zsh": true,
	"cmd": true, "powershell": true, "pwsh": true, "go": true, "java": true, "ruby": true, "dotnet": true,
}

// isLauncher reports whether command is a generic launcher.
func isLauncher(command string) bool {
	return launchers[strings.ToLower(strings.TrimSuffix(filepath.Base(strings.ReplaceAll(command, `\`, "/")), ".exe"))]
}

// valueFlags are container options followed by a value, skipped to find
// the image.
var valueFlags = map[string]bool{
	"-e": true, "--env": true, "-v": true, "--volume": true, "-p": true, "--publish": true, "--name": true, "--network": true, "-w": true,
	"--workdir": true, "-u": true, "--user": true, "--mount": true, "--env-file": true, "--entrypoint": true, "-l": true, "--label": true,
	"--platform": true, "--from": true, "--with": true, "--memory": true, "--cpus": true, "--pull": true, "-c": true,
}

// launched returns what a launcher runs: its first argument that is not
// an option (for docker and podman, after run). "" when command is not a
// launcher.
func launched(command string, raws []json.RawMessage) string {
	if !isLauncher(command) {
		return ""
	}
	var args []string
	for _, raw := range raws {
		var a string
		json.Unmarshal(raw, &a)
		args = append(args, a)
	}
	base := strings.ToLower(strings.TrimSuffix(filepath.Base(strings.ReplaceAll(command, `\`, "/")), ".exe"))
	skip := map[string]bool{}
	switch base {
	case "docker", "podman":
		skip = map[string]bool{"run": true, "container": true}
	case "npm", "pnpm", "yarn", "bun", "deno", "uv":
		skip = map[string]bool{"exec": true, "dlx": true, "x": true, "run": true, "tool": true}
	case "pipx":
		skip = map[string]bool{"run": true}
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			continue
		case strings.HasPrefix(a, "-"):
			if valueFlags[a] && !strings.Contains(a, "=") {
				i++
			}
			continue
		case skip[a]:
			continue
		}
		if looksSecret(a) || assignWord.MatchString(a) {
			return redacted
		}
		return a
	}
	return ""
}
