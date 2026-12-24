// SPDX-License-Identifier: FSL-1.1-ALv2

// Package agentwatch finds the AI agents on a machine (Claude Code,
// Cursor, Copilot's agent mode, Codex, Gemini CLI and others): which are
// installed for which user, which are running, and which MCP servers they
// start. It reads configuration files and the process list, nothing else.
//
// What it keeps is metadata: the agent, the user, the config files, each
// MCP server's name, executable and transport, and the names of the
// environment variables it is given. It never keeps a process's
// command-line arguments, an environment variable's value, or anything an
// agent was asked or answered: those can hold credentials and private
// text.
package agentwatch

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Process is a running process, as kept: no arguments.
type Process struct {
	PID  int    `json:"pid"`
	User string `json:"user,omitempty"`
	Exe  string `json:"exe"` // the executable, without its arguments
	// Modes are read from its command line, which is not kept: "bypass"
	// when it was started to act without asking.
	Modes []string `json:"modes,omitempty"`
}

// MCPServer is one Model Context Protocol server an agent is configured to
// start or reach.
type MCPServer struct {
	Name      string   `json:"name"`
	Source    string   `json:"source"`               // the config file that names it
	Scope     string   `json:"scope,omitempty"`      // a project folder, when the config is per project
	Transport string   `json:"transport"`            // stdio, http or sse
	Command   string   `json:"command,omitempty"`    // the executable it runs (stdio), without arguments
	Host      string   `json:"host,omitempty"`       // the host it connects to (http, sse), without path or query
	EnvKeys   []string `json:"env_keys,omitempty"`   // names of the environment variables it is given; never values
	ArgsCount int      `json:"args_count,omitempty"` // how many arguments, not what they are
	// Package is what a launcher (npx, uvx, docker run, node, python) is
	// told to run: its first argument that is not an option, the package,
	// image or script that is the server. Other arguments are not kept.
	Package string `json:"package,omitempty"`
	// Dirs are arguments that name existing folders: the folders a file
	// server is given. Other arguments are not kept.
	Dirs []string `json:"dirs,omitempty"`

	// plaintext are the names of environment variables, headers or the
	// URL that hold a credential written out; reported as Credentials.
	plaintext []string
}

// Agent is one agent family installed or running for one user.
type Agent struct {
	Family       string       `json:"family"`
	Name         string       `json:"name"`
	Vendor       string       `json:"vendor"`
	User         string       `json:"user"`
	Home         string       `json:"home,omitempty"`
	Installed    bool         `json:"installed"`
	Running      bool         `json:"running"`
	Version      string       `json:"version,omitempty"`
	Configs      []string     `json:"configs,omitempty"`
	Processes    []Process    `json:"processes,omitempty"`
	MCPServers   []MCPServer  `json:"mcp_servers,omitempty"`
	Capabilities Capabilities `json:"capabilities"`
	// Owner says who answers for it.
	Owner Owner `json:"owner"`
	// Reach are the keys and credential files it can read.
	Reach []Reach `json:"reach,omitempty"`
	// Credentials are credentials written in plain text into its
	// configuration (where and their names; never the values).
	Credentials []Credential `json:"plaintext_credentials,omitempty"`
	// Evidence is what its own logs show it touching (only with
	// Options.Logs).
	Evidence []Evidence `json:"evidence,omitempty"`
	// Violations are the ways it breaks the policy.
	Violations []Violation `json:"violations,omitempty"`
	Notes      []string    `json:"notes,omitempty"`

	// claudeDir and codexHome are where a running agent was told to keep
	// its settings (CLAUDE_CONFIG_DIR, CODEX_HOME), when not in the home.
	claudeDir, codexHome string
	// projectSettings are projects' own .claude/settings*.json files the
	// sweep found.
	projectSettings []string
}

// claudeDir is the folder Claude Code keeps its settings in.
func claudeDir(a *Agent) string {
	if a.claudeDir != "" {
		return a.claudeDir
	}
	return filepath.Join(a.Home, ".claude")
}

// codexHome is the folder Codex keeps its settings in.
func codexHome(a *Agent) string {
	if a.codexHome != "" {
		return a.codexHome
	}
	return filepath.Join(a.Home, ".codex")
}

// Report is what one scan found on one machine.
type Report struct {
	Tool    string    `json:"tool"`
	Version string    `json:"version"`
	Host    string    `json:"host"`
	OS      string    `json:"os"`
	Started time.Time `json:"started"`
	Homes   []string  `json:"homes"`
	Agents  []Agent   `json:"agents"`
	// Secrets is how many keys and credential files were checked against
	// the agents' reach: from scans (--with) and well-known locations.
	Secrets int `json:"secrets_checked"`
	// Policy is the policy agents were checked against.
	Policy string `json:"policy"`
	// MCPConfigs are MCP configurations found outside known agents'
	// folders (the sweep).
	MCPConfigs []MCPConfig `json:"mcp_configs,omitempty"`
	// Unknown are running processes that look like AI agents agentwatch
	// does not recognize; AmbientKeys are AI provider keys exported in a
	// user's shell.
	Unknown     []UnknownAgent `json:"unknown_agents,omitempty"`
	AmbientKeys []AmbientKey   `json:"ambient_ai_keys,omitempty"`
	// LogsSince is set when agents' own logs were read, from this time.
	LogsSince *time.Time `json:"logs_since,omitempty"`
	Notes     []string   `json:"notes,omitempty"`
}

// ToolVersion is reported in results; the command line sets it.
var ToolVersion = "dev"

// Options configure a scan.
type Options struct {
	// GOOS is the operating system whose layout to read (default: this
	// one). Tests read other systems' layouts from fixtures.
	GOOS string
	// Homes are the home folders to read, each with its user's name. By
	// default the current user's; run as an administrator, every user's.
	Homes []Home
	// Processes lists running processes (default: ps, or tasklist on
	// Windows). NoProcesses skips the process list.
	Processes   func() ([]RawProcess, error)
	NoProcesses bool
	Host        string
	Now         func() time.Time
	// Secrets are keys and keystores a Rewrap scan found (LoadScan);
	// well-known credential files in each home are added to them.
	Secrets []Secret
	// People map OS accounts to people; Systems are a planning file's
	// systems, for ownership.
	People  []Person
	Systems []System
	// Policy to check agents against (default Baseline).
	Policy *Policy
	// Protected are paths whose every file an agent touches is recorded
	// from its logs, not only keys and credentials (the policy's own
	// protected_paths are added). rewrap-agent gets them from the control
	// plane's policy.
	Protected []string
	// Families are custom agent families to recognize besides the built-in
	// ones (LoadFamilies).
	Families []Family
	// NoSweep skips the walk of each home for MCP configurations outside
	// the known agents' folders.
	NoSweep bool
	// Logs reads the agents' own session logs (Claude Code, Codex) from
	// LogsSince on, for evidence of secrets they touched. Opt-in: off by
	// default. Only tool, path and time are kept.
	Logs      bool
	LogsSince time.Time
}

// Home is a user's home folder.
type Home struct {
	User string
	Path string
}

// RawProcess is a process as listed, with its command line, which is used
// to recognize the agent and then dropped.
type RawProcess struct {
	PID     int
	PPID    int
	User    string
	Exe     string
	Cmdline string
	// EnvNames are the names of AI provider keys in its environment
	// (Linux), never their values.
	EnvNames []string
	// ConfigDirs are where it was told to keep its settings
	// (CLAUDE_CONFIG_DIR, CODEX_HOME), from its environment (Linux).
	ConfigDirs map[string]string
}

// Scan finds the agents.
func Scan(o Options) (*Report, error) {
	goos := o.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	host := o.Host
	if host == "" {
		host, _ = os.Hostname()
	}
	homes := o.Homes
	if len(homes) == 0 {
		var err error
		if homes, err = DefaultHomes(goos); err != nil {
			return nil, err
		}
	}
	rep := &Report{Tool: "rewrap-agentwatch", Version: ToolVersion, Host: host, OS: goos, Started: now().UTC(), Agents: []Agent{}}
	agents := map[string]*Agent{} // family|user
	get := func(f Family, usr, home string) *Agent {
		k := f.ID + "|" + usr
		if a := agents[k]; a != nil {
			return a
		}
		a := &Agent{Family: f.ID, Name: f.Name, Vendor: f.Vendor, User: usr, Home: home}
		agents[k] = a
		return a
	}
	fams := append(append([]Family(nil), Families...), o.Families...)
	for _, h := range homes {
		rep.Homes = append(rep.Homes, h.Path)
		for _, f := range fams {
			a := &Agent{Family: f.ID, Name: f.Name, Vendor: f.Vendor, User: h.User, Home: h.Path}
			need := f.needs == ""
			for _, c := range f.configs(goos, h.Path) {
				if readConfig(a, c) && c.kind == f.needs {
					need = true
				}
			}
			if len(a.Configs) > 0 && need {
				a.Installed = true
				agents[f.ID+"|"+h.User] = a
			}
		}
	}
	if !o.NoProcesses {
		list := o.Processes
		if list == nil {
			list = func() ([]RawProcess, error) { return listProcesses(goos) }
		}
		procs, err := list()
		if err != nil {
			rep.Notes = append(rep.Notes, "the process list could not be read, so running agents are not shown: "+err.Error())
		}
		for _, p := range procs {
			id := matchIn(fams, p.Exe, p.Cmdline)
			if id == "" {
				continue
			}
			f, _ := familyIn(fams, id)
			if f.needs != "" && agents[f.ID+"|"+p.User] == nil {
				continue // VS Code without Copilot's agent extension is not an agent
			}
			// Only the users whose homes are read: the report covers them.
			home := ""
			for _, h := range homes {
				if h.User == p.User {
					home = h.Path
				}
			}
			if home == "" {
				continue
			}
			a := get(f, p.User, home)
			movedConfig(a, p.ConfigDirs)
			a.Running = true
			a.Processes = append(a.Processes, Process{PID: p.PID, User: p.User, Exe: p.Exe, Modes: processModes(f.ID, p.Cmdline)})
		}
		known := map[int]bool{}
		for _, a := range agents {
			for _, p := range a.Processes {
				known[p.PID] = true
			}
		}
		users := map[string]bool{}
		for _, h := range homes {
			users[h.User] = true
		}
		rep.Unknown, rep.AmbientKeys = unknownAgents(procs, known, users)
	}
	if !o.NoSweep {
		now := time.Now
		for _, h := range homes {
			sweep(rep, agents, h, goos, now)
		}
	}
	pol := Baseline()
	if o.Policy != nil {
		pol = *o.Policy
	}
	rep.Policy = pol.Name
	for i := range rep.MCPConfigs {
		rep.MCPConfigs[i].Violations = pol.CheckMCP(rep.MCPConfigs[i])
	}
	for i := range rep.Unknown {
		rep.Unknown[i].Violations = pol.CheckUnknown(rep.Unknown[i])
	}
	if o.Logs {
		t := o.LogsSince.UTC()
		rep.LogsSince = &t
	}
	secrets := append([]Secret(nil), o.Secrets...)
	for _, h := range homes {
		secrets = append(secrets, knownSecrets(h.Path)...)
	}
	secrets = uniqSecrets(secrets)
	rep.Secrets = len(secrets)
	protected := append([]string(nil), o.Protected...)
	if o.Policy != nil {
		protected = append(protected, o.Policy.ProtectedPaths...)
	}
	for _, a := range agents {
		a.Capabilities = capabilities(a, goos)
		a.Reach = reach(a, secrets)
		a.Credentials = credentials(a, goos)
		a.Owner = owner(a, host, o.People, o.Systems)
		if o.Logs {
			var notes []string
			a.Evidence, notes = evidence(a, secrets, protected, o.LogsSince)
			a.Notes = append(a.Notes, notes...)
		}
		a.Violations = pol.Check(a, host)
		sort.Strings(a.Configs)
		sort.Slice(a.Processes, func(i, j int) bool { return a.Processes[i].PID < a.Processes[j].PID })
		sort.Slice(a.MCPServers, func(i, j int) bool {
			if a.MCPServers[i].Scope != a.MCPServers[j].Scope {
				return a.MCPServers[i].Scope < a.MCPServers[j].Scope
			}
			return a.MCPServers[i].Name < a.MCPServers[j].Name
		})
		rep.Agents = append(rep.Agents, *a)
	}
	sort.Slice(rep.Agents, func(i, j int) bool {
		if rep.Agents[i].User != rep.Agents[j].User {
			return rep.Agents[i].User < rep.Agents[j].User
		}
		return rep.Agents[i].Family < rep.Agents[j].Family
	})
	return rep, nil
}

// movedConfig reads the settings of an agent started with its settings
// folder moved out of the home (CLAUDE_CONFIG_DIR, CODEX_HOME): otherwise
// what it may do would be read from files it does not use.
func movedConfig(a *Agent, dirs map[string]string) {
	var specs []configSpec
	switch d := ""; a.Family {
	case "claude-code":
		if d = filepath.Clean(dirs["CLAUDE_CONFIG_DIR"]); a.claudeDir != "" || !filepath.IsAbs(d) || d == filepath.Join(a.Home, ".claude") {
			return
		}
		a.claudeDir = d
		a.Notes = append(a.Notes, "runs with CLAUDE_CONFIG_DIR="+d+": its settings there are read")
		specs = []configSpec{{path: filepath.Join(d, "settings.json"), kind: kindPresence}, {path: filepath.Join(d, "settings.local.json"), kind: kindPresence},
			{path: filepath.Join(d, ".claude.json"), kind: kindClaudeJSON}}
	case "codex":
		if d = filepath.Clean(dirs["CODEX_HOME"]); a.codexHome != "" || !filepath.IsAbs(d) || d == filepath.Join(a.Home, ".codex") {
			return
		}
		a.codexHome = d
		a.Notes = append(a.Notes, "runs with CODEX_HOME="+d+": its settings there are read")
		specs = []configSpec{{path: filepath.Join(d, "config.toml"), kind: kindCodexTOML}}
	}
	for _, c := range specs {
		if readConfig(a, c) {
			a.Installed = true
		}
	}
}

// DefaultHomes returns the current user's home; for an administrator, the
// home of every user on the machine.
func DefaultHomes(goos string) ([]Home, error) {
	admin := os.Geteuid() == 0
	if admin {
		var roots []string
		switch goos {
		case "darwin":
			roots = []string{"/Users"}
		case "windows":
			roots = []string{`C:\Users`}
		default:
			roots = []string{"/home"}
		}
		var out []Home
		for _, r := range roots {
			entries, _ := os.ReadDir(r)
			for _, e := range entries {
				if !e.IsDir() || e.Name() == "Shared" || e.Name() == "Public" || strings.HasPrefix(e.Name(), ".") {
					continue
				}
				out = append(out, Home{User: e.Name(), Path: filepath.Join(r, e.Name())})
			}
		}
		if goos == "linux" {
			if _, err := os.Stat("/root"); err == nil {
				out = append(out, Home{User: "root", Path: "/root"})
			}
		}
		if len(out) > 0 {
			return out, nil
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	name := filepath.Base(home)
	if u, err := user.Current(); err == nil && u.Username != "" {
		name = u.Username
		if i := strings.LastIndex(name, `\`); i >= 0 {
			name = name[i+1:]
		}
	}
	return []Home{{User: name, Path: home}}, nil
}

// readConfig records one config file or folder, if it exists, and what it
// says about MCP servers and the version. It reports whether it existed.
func readConfig(a *Agent, c configSpec) bool {
	if c.kind == kindExtension {
		entries, err := os.ReadDir(c.path)
		if err != nil {
			return false
		}
		best := ""
		for _, e := range entries {
			if e.IsDir() && strings.HasPrefix(e.Name(), c.prefix) {
				v := strings.TrimPrefix(e.Name(), c.prefix)
				if best == "" || versionLess(best, v) {
					best = v
				}
			}
		}
		if best == "" {
			return false
		}
		a.Configs = append(a.Configs, filepath.Join(c.path, c.prefix+best))
		if a.Version == "" {
			a.Version = best
		}
		return true
	}
	fi, err := os.Stat(c.path)
	if err != nil {
		return false
	}
	if c.kind == kindAppInfoPlist {
		// The app's version, not one of the user's files.
		if v := plistVersion(c.path); v != "" && a.Version == "" {
			a.Version = v
		}
		return false
	}
	a.Configs = append(a.Configs, c.path)
	if fi.IsDir() || c.kind == kindPresence {
		return true
	}
	if c.kind == kindClaudeJSON {
		// ~/.claude.json keeps the history of every project and often
		// grows past what other configs may be: it is read as a stream,
		// keeping only the MCP servers.
		servers, err := claudeJSONFile(c.path)
		if err != nil {
			a.Notes = append(a.Notes, fmt.Sprintf("%s: %v (MCP servers in it may not all be listed)", c.path, err))
		}
		a.MCPServers = append(a.MCPServers, servers...)
		return true
	}
	b, err := readRegular(c.path, maxConfig)
	if err != nil {
		a.Notes = append(a.Notes, fmt.Sprintf("%s: cannot be read: %v", c.path, err))
		return true
	}
	var servers []MCPServer
	switch c.kind {
	case kindMCPServers:
		servers, err = mcpFromJSON(b, c.path, "mcpServers")
	case kindVSCodeMCP:
		servers, err = mcpFromJSON(b, c.path, "servers")
	case kindVSCodeSet:
		servers, err = vscodeSettings(b, c.path)
	case kindClaudeJSON:
		servers, err = claudeJSON(b, c.path)
	case kindCodexTOML:
		servers, err = codexTOML(b, c.path)
	}
	if err != nil {
		a.Notes = append(a.Notes, fmt.Sprintf("%s: %v (MCP servers in it are not listed)", c.path, err))
	}
	a.MCPServers = append(a.MCPServers, servers...)
	return true
}

type rawServer struct {
	Command string                     `json:"command"`
	Args    []json.RawMessage          `json:"args"`
	Env     map[string]json.RawMessage `json:"env"`
	Headers map[string]json.RawMessage `json:"headers"`
	URL     string                     `json:"url"`
	HTTPURL string                     `json:"httpUrl"`
	ServURL string                     `json:"serverUrl"`
	Type    string                     `json:"type"`
}

func server(name, source, scope string, r rawServer) MCPServer {
	s := MCPServer{Name: name, Source: source, Scope: scope, ArgsCount: len(r.Args)}
	for _, raw := range r.Args {
		var arg string
		if json.Unmarshal(raw, &arg) == nil && filepath.IsAbs(arg) {
			if fi, err := os.Stat(arg); err == nil && fi.IsDir() {
				s.Dirs = append(s.Dirs, filepath.Clean(arg))
			}
		}
	}
	u := r.URL
	if u == "" {
		u = r.HTTPURL
	}
	if u == "" {
		u = r.ServURL
	}
	switch {
	case u != "":
		s.Transport = "http"
		if strings.Contains(strings.ToLower(r.Type), "sse") {
			s.Transport = "sse"
		}
		s.Host = urlHost(u)
	default:
		s.Transport = "stdio"
		exe, extra := commandExe(r.Command, true)
		s.Command = exe
		// Words written into the command besides the program ("env
		// GITHUB_TOKEN=ghp_... npx") are not kept; a credential among them
		// is reported by name.
		if len(plaintextArgs(rawArgs(extra))) > 0 || plaintextAssign(extra) {
			s.plaintext = append(s.plaintext, "command")
		}
	}
	if looksSecret(name) {
		// A server named with a token ("sk-ant-..."): the name is not kept.
		s.Name = redacted
		s.plaintext = append(s.plaintext, "name")
	}
	for k := range r.Env {
		if looksSecret(k) {
			k = redacted
		}
		s.EnvKeys = append(s.EnvKeys, k)
	}
	s.plaintext = append(append(s.plaintext, plaintextIn(r.Env)...), plaintextIn(r.Headers)...)
	for k, raw := range r.Headers {
		var v string
		if json.Unmarshal(raw, &v) == nil && strings.EqualFold(k, "Authorization") && !contains(s.plaintext, k) && isPlaintext("auth", v) {
			s.plaintext = append(s.plaintext, k)
		}
	}
	if u != "" && (urlSecret.MatchString(u) || urlPathSecret(u)) {
		s.plaintext = append(s.plaintext, "url")
	}
	s.plaintext = append(s.plaintext, plaintextArgs(r.Args)...)
	if s.Transport == "stdio" {
		s.Package = launched(s.Command, r.Args)
	}
	for i, k := range s.plaintext {
		if looksSecret(k) {
			s.plaintext[i] = redacted
		}
	}
	sort.Strings(s.EnvKeys)
	return s
}

// plaintextArgs finds credentials written into a server's command line: a
// URL with a password or token (postgres://app:pw@db), --token=VALUE,
// --token VALUE, or a value in a known token shape. They are named by
// position (args[2]); the values are not kept.
func plaintextArgs(raws []json.RawMessage) []string {
	args := make([]string, len(raws))
	for i, raw := range raws {
		json.Unmarshal(raw, &args[i])
	}
	var out []string
	for i, a := range args {
		hit := false
		if k, v, ok := strings.Cut(a, "="); ok && strings.HasPrefix(k, "-") {
			hit = isPlaintext(strings.TrimLeft(k, "-"), v)
		} else if i > 0 && strings.HasPrefix(args[i-1], "-") && !strings.Contains(args[i-1], "=") && secretName.MatchString(args[i-1]) && !strings.HasPrefix(a, "-") {
			hit = isPlaintext(strings.TrimLeft(args[i-1], "-"), a)
		} else {
			v := strings.TrimSpace(a)
			hit = !reference.MatchString(v) && (secretValue.MatchString(v) || urlSecret.MatchString(v))
		}
		if hit {
			out = append(out, fmt.Sprintf("args[%d]", i))
		}
	}
	return out
}

var hostRe = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*://([^/?#]*)`)

// urlHost returns a URL's host and port, without credentials, path or
// query (which can hold tokens).
func urlHost(u string) string {
	m := hostRe.FindStringSubmatch(u)
	if m == nil {
		return ""
	}
	h := m[1]
	if i := strings.LastIndex(h, "@"); i >= 0 {
		h = h[i+1:]
	}
	return h
}

func mcpFromJSON(b []byte, source, key string) ([]MCPServer, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(jsonc(b), &doc); err != nil {
		return nil, errors.New("not valid JSON")
	}
	return serversIn(doc[key], source, "")
}

func serversIn(raw json.RawMessage, source, scope string) ([]MCPServer, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var m map[string]rawServer
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, errors.New("MCP servers are not in the expected form")
	}
	var out []MCPServer
	for name, r := range m {
		out = append(out, server(name, source, scope, r))
	}
	return out, nil
}

// vscodeSettings reads MCP servers from VS Code's settings ("mcp":
// {"servers": ...}).
func vscodeSettings(b []byte, source string) ([]MCPServer, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(jsonc(b), &doc); err != nil {
		return nil, errors.New("not valid JSON")
	}
	var mcp map[string]json.RawMessage
	if raw := doc["mcp"]; len(raw) > 0 {
		if err := json.Unmarshal(raw, &mcp); err != nil {
			return nil, errors.New(`"mcp" is not an object`)
		}
	}
	return serversIn(mcp["servers"], source, "")
}

// maxClaudeJSON caps what is read of ~/.claude.json, as a stream.
const maxClaudeJSON = 1 << 30

// claudeJSONFile reads ~/.claude.json as a stream.
func claudeJSONFile(path string) ([]MCPServer, error) {
	f, err := openRegular(path)
	if err != nil {
		return nil, fmt.Errorf("cannot be read: %v", err)
	}
	defer f.Close()
	return claudeJSONFrom(io.LimitReader(f, maxClaudeJSON), path)
}

// claudeJSON reads ~/.claude.json: user-wide servers at the top, and each
// project's under "projects".
func claudeJSON(b []byte, source string) ([]MCPServer, error) {
	return claudeJSONFrom(bytes.NewReader(b), source)
}

// claudeJSONFrom reads the MCP servers of ~/.claude.json token by token,
// skipping everything else (the history), so that its size does not
// matter.
func claudeJSONFrom(r io.Reader, source string) ([]MCPServer, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	if b, _ := br.Peek(3); bytes.Equal(b, utf8BOM) {
		br.Discard(3)
	}
	dec := json.NewDecoder(br)
	bad := errors.New("not valid JSON")
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, bad
	}
	var out []MCPServer
	var errs error
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return out, bad
		}
		switch k {
		case "mcpServers":
			var raw json.RawMessage
			if dec.Decode(&raw) != nil {
				return out, bad
			}
			s, e := serversIn(raw, source, "")
			out, errs = append(out, s...), errors.Join(errs, e)
		case "projects":
			t, err := dec.Token()
			if err != nil {
				return out, bad
			}
			if t != json.Delim('{') {
				if skipJSON(dec, t) != nil {
					return out, bad
				}
				continue
			}
			for dec.More() {
				dt, err := dec.Token()
				dir, _ := dt.(string)
				if err != nil {
					return out, bad
				}
				pt, err := dec.Token()
				if err != nil {
					return out, bad
				}
				if pt != json.Delim('{') {
					if skipJSON(dec, pt) != nil {
						return out, bad
					}
					continue
				}
				for dec.More() {
					pk, err := dec.Token()
					if err != nil {
						return out, bad
					}
					if pk == "mcpServers" {
						var raw json.RawMessage
						if dec.Decode(&raw) != nil {
							return out, bad
						}
						s, e := serversIn(raw, source, dir)
						out, errs = append(out, s...), errors.Join(errs, e)
						continue
					}
					vt, err := dec.Token()
					if err != nil || skipJSON(dec, vt) != nil {
						return out, bad
					}
				}
				if _, err := dec.Token(); err != nil { // }
					return out, bad
				}
			}
			if _, err := dec.Token(); err != nil { // }
				return out, bad
			}
		default:
			vt, err := dec.Token()
			if err != nil || skipJSON(dec, vt) != nil {
				return out, bad
			}
		}
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return out, bad
	}
	return out, errs
}

// skipJSON skips the rest of a value whose first token was t.
func skipJSON(dec *json.Decoder, t json.Token) error {
	if t != json.Delim('{') && t != json.Delim('[') {
		return nil
	}
	for depth := 1; depth > 0; {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		switch t {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
	}
	return nil
}

var (
	tomlTable = regexp.MustCompile(`^\[mcp_servers\.(?:"([^"]+)"|([^\]".]+))(\.env)?\]\s*$`)
	tomlKey   = regexp.MustCompile(`^([A-Za-z0-9_-]+)\s*=\s*(.*)$`)
)

// codexTOML reads the MCP servers of Codex's config.toml, in every form
// TOML allows: [mcp_servers.NAME] tables (bare, "quoted" or 'literal'
// names), an [mcp_servers] table of inline tables, and dotted keys
// (mcp_servers.NAME.command = ...). For each it reads the command, its
// arguments, the url, the headers and the env. When the file is not valid
// TOML, the servers a line-by-line reading finds are listed too.
func codexTOML(b []byte, source string) ([]MCPServer, error) {
	doc, err := parseTOML(b)
	var out []MCPServer
	seen := map[string]bool{}
	servers, _ := doc["mcp_servers"].(map[string]any)
	names := make([]string, 0, len(servers))
	for name := range servers {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		t, ok := servers[name].(map[string]any)
		if !ok {
			continue
		}
		r := rawServer{Command: tomlStr(t, "command"), URL: tomlStr(t, "url"), Type: tomlStr(t, "type"),
			Env: tomlStrings(t["env"]), Headers: tomlStrings(t["http_headers"])}
		for k, v := range tomlStrings(t["headers"]) {
			r.Headers[k] = v
		}
		if list, ok := t["args"].([]any); ok {
			for _, a := range list {
				s, _ := a.(string)
				r.Args = append(r.Args, jsonString(s))
			}
		}
		seen[name] = true
		out = append(out, server(name, source, "", r))
	}
	if err != nil {
		old, _ := codexTOMLLines(b, source)
		for _, s := range old {
			if !seen[s.Name] {
				out = append(out, s)
			}
		}
	}
	return out, err
}

// tomlStrings returns a table's string values as JSON strings.
func tomlStrings(v any) map[string]json.RawMessage {
	out := map[string]json.RawMessage{}
	t, _ := v.(map[string]any)
	for k, x := range t {
		if s, ok := x.(string); ok {
			out[k] = jsonString(s)
		}
	}
	return out
}

// codexTOMLLines is the line-by-line reading of [mcp_servers.NAME] tables,
// for a file that is not valid TOML.
func codexTOMLLines(b []byte, source string) ([]MCPServer, error) {
	servers := map[string]*rawServer{}
	var order []string
	var cur *rawServer
	inEnv := false
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			m := tomlTable.FindStringSubmatch(line)
			cur, inEnv = nil, false
			if m != nil {
				name := m[1] + m[2]
				if servers[name] == nil {
					servers[name] = &rawServer{Env: map[string]json.RawMessage{}}
					order = append(order, name)
				}
				cur, inEnv = servers[name], m[3] != ""
			}
			continue
		}
		if cur == nil {
			continue
		}
		m := tomlKey.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		key, val := m[1], strings.TrimSpace(m[2])
		switch {
		case inEnv:
			cur.Env[key] = jsonString(tomlString(val))
		case key == "command":
			cur.Command = tomlString(val)
		case key == "url":
			cur.URL = tomlString(val)
		case key == "args":
			cur.Args = make([]json.RawMessage, strings.Count(val, ",")+boolInt(strings.Contains(val, `"`) || strings.Contains(val, "'")))
		case key == "env" && strings.HasPrefix(val, "{"):
			for _, part := range strings.Split(strings.Trim(val, "{} "), ",") {
				if k, v, ok := strings.Cut(part, "="); ok && strings.TrimSpace(k) != "" {
					cur.Env[strings.Trim(strings.TrimSpace(k), `"`)] = jsonString(tomlString(v))
				}
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	var out []MCPServer
	for _, name := range order {
		out = append(out, server(name, source, "", *servers[name]))
	}
	return out, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func tomlString(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') {
		if i := strings.IndexByte(v[1:], v[0]); i >= 0 {
			return v[1 : i+1]
		}
	}
	return v
}

// jsonc turns JSON with comments and trailing commas (VS Code's format)
// into JSON.
func jsonc(b []byte) []byte {
	var out bytes.Buffer
	inStr, esc := false, false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if inStr {
			out.WriteByte(c)
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
			continue
		}
		switch {
		case c == '"':
			inStr = true
			out.WriteByte(c)
		case c == '/' && i+1 < len(b) && b[i+1] == '/':
			for i < len(b) && b[i] != '\n' {
				i++
			}
			out.WriteByte('\n')
		case c == '/' && i+1 < len(b) && b[i+1] == '*':
			i += 2
			for i+1 < len(b) && !(b[i] == '*' && b[i+1] == '/') {
				i++
			}
			i++
		default:
			out.WriteByte(c)
		}
	}
	return trailingComma.ReplaceAll(out.Bytes(), []byte("$1"))
}

var trailingComma = regexp.MustCompile(`,(\s*[}\]])`)

var plistShort = regexp.MustCompile(`<key>CFBundleShortVersionString</key>\s*<string>([^<]+)</string>`)

func plistVersion(path string) string {
	b, err := readRegular(path, maxConfig)
	if err != nil {
		return ""
	}
	if m := plistShort.FindSubmatch(b); m != nil {
		return string(m[1])
	}
	return ""
}

// versionLess compares dotted versions numerically where it can.
func versionLess(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		na, ea := strconv.Atoi(strings.SplitN(pa[i], "-", 2)[0])
		nb, eb := strconv.Atoi(strings.SplitN(pb[i], "-", 2)[0])
		if ea == nil && eb == nil && na != nb {
			return na < nb
		}
		if (ea != nil || eb != nil) && pa[i] != pb[i] {
			return pa[i] < pb[i]
		}
	}
	return len(pa) < len(pb)
}

// listProcesses lists processes with ps (macOS, Linux) or tasklist
// (Windows).
func listProcesses(goos string) ([]RawProcess, error) {
	if goos == "windows" {
		out, err := exec.Command("tasklist", "/v", "/fo", "csv", "/nh").Output()
		if err != nil {
			return nil, err
		}
		return parseTasklist(out), nil
	}
	// The user id, not the name: ps cuts names longer than 8 characters
	// ("averylon+"), which then match no home and hide the agent.
	out, err := exec.Command("ps", "-axww", "-o", "pid=,ppid=,uid=,args=").Output()
	if err != nil {
		return nil, err
	}
	ps := parsePS(out)
	resolveUsers(ps, func(uid string) (string, error) {
		u, err := user.LookupId(uid)
		if err != nil {
			return "", err
		}
		return u.Username, nil
	})
	for i := range ps {
		ps[i].EnvNames, ps[i].ConfigDirs = envNames(ps[i].PID)
	}
	return ps, nil
}

func parsePS(out []byte) []RawProcess {
	var ps []RawProcess
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		// pid ppid user args...
		f := strings.Fields(sc.Text())
		if len(f) < 4 {
			continue
		}
		pid, err := strconv.Atoi(f[0])
		if err != nil {
			continue
		}
		ppid, _ := strconv.Atoi(f[1])
		cmdline := strings.Join(f[3:], " ")
		ps = append(ps, RawProcess{PID: pid, PPID: ppid, User: f[2], Exe: exeOf(cmdline), Cmdline: cmdline})
	}
	return ps
}

// resolveUsers turns the numeric user ids ps listed into account names.
// An id with no name stays a number.
func resolveUsers(ps []RawProcess, lookup func(uid string) (string, error)) {
	names := map[string]string{}
	for i := range ps {
		uid := ps[i].User
		if _, err := strconv.Atoi(uid); err != nil {
			continue // already a name
		}
		name, ok := names[uid]
		if !ok {
			if n, err := lookup(uid); err == nil && n != "" {
				name = n
			} else {
				name = uid
			}
			names[uid] = name
		}
		ps[i].User = name
	}
}

// exeOf returns the executable of a command line: the first word, or a
// macOS application path that contains spaces.
func exeOf(cmdline string) string {
	if i := strings.Index(cmdline, ".app/Contents/MacOS/"); i >= 0 {
		rest := cmdline[i+len(".app/Contents/MacOS/"):]
		if j := strings.IndexByte(rest, ' '); j >= 0 {
			rest = rest[:j]
		}
		return cmdline[:i] + ".app/Contents/MacOS/" + rest
	}
	exe, _, _ := strings.Cut(cmdline, " ")
	return exe
}

func parseTasklist(out []byte) []RawProcess {
	var ps []RawProcess
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		cols := csvFields(sc.Text())
		if len(cols) < 7 {
			continue
		}
		pid, err := strconv.Atoi(cols[1])
		if err != nil {
			continue
		}
		usr := cols[6]
		if i := strings.LastIndex(usr, `\`); i >= 0 {
			usr = usr[i+1:]
		}
		ps = append(ps, RawProcess{PID: pid, User: usr, Exe: cols[0], Cmdline: cols[0]})
	}
	return ps
}

func csvFields(line string) []string {
	var out []string
	for _, f := range strings.Split(line, `","`) {
		out = append(out, strings.Trim(f, `"`))
	}
	return out
}

func jsonString(v string) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

func contains(s []string, x string) bool {
	for _, v := range s {
		if v == x {
			return true
		}
	}
	return false
}

func uniqSecrets(s []Secret) []Secret {
	seen := map[string]int{}
	var out []Secret
	for _, x := range s {
		if i, ok := seen[x.Path]; ok {
			// A scan's verdict says more than the file's name.
			if x.Source == "scan" {
				out[i] = x
			}
			continue
		}
		seen[x.Path] = len(out)
		out = append(out, x)
	}
	return out
}

// Reassess applies a policy, people and systems to a report made
// elsewhere (the control plane does, with its own policy and directory):
// an owner the machine did not know is filled in, and the violations are
// worked out again. Everything else stays as the machine reported it.
func (r *Report) Reassess(p Policy, people []Person, systems []System) {
	r.Policy = p.Name
	for i := range r.Agents {
		a := &r.Agents[i]
		o := owner(a, r.Host, people, systems)
		if a.Owner.Person == "" {
			a.Owner.Person, a.Owner.Name = o.Person, o.Name
		}
		if o.System != "" {
			a.Owner.System, a.Owner.SystemName, a.Owner.SystemOwner, a.Owner.Team = o.System, o.SystemName, o.SystemOwner, o.Team
		}
		a.Owner.Why = uniq(append(a.Owner.Why, o.Why...))
		a.Owner.Known = a.Owner.Person != "" || a.Owner.SystemOwner != "" || a.Owner.Team != ""
		a.Violations = p.Check(a, r.Host)
	}
	for i := range r.MCPConfigs {
		r.MCPConfigs[i].Violations = p.CheckMCP(r.MCPConfigs[i])
	}
	for i := range r.Unknown {
		r.Unknown[i].Violations = p.CheckUnknown(r.Unknown[i])
	}
}

// Events reads the agents' own logs from since on and returns each time
// one touched a key or credential file, or any file in a protected path
// (Options.Protected): the fast path between full
// reports (rewrap-agent's alert_interval). It reads configs and logs
// only, not the process list.
func Events(o Options, since time.Time) ([]Event, error) {
	o.NoProcesses, o.NoSweep, o.Logs, o.LogsSince = true, true, true, since
	r, err := Scan(o)
	if err != nil {
		return nil, err
	}
	var out []Event
	for _, a := range r.Agents {
		for _, e := range a.Evidence {
			out = append(out, Event{Host: r.Host, User: a.User, Home: a.Home, Family: a.Family, Agent: a.Name, Evidence: e})
		}
	}
	return out, nil
}
