// SPDX-License-Identifier: FSL-1.1-ALv2

package agentwatch

import (
	"bufio"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Evidence is one time an agent's own log shows it touching a secret.
// Only the tool, the path and the time are kept: never the command, the
// file's content, or anything the agent was asked or answered.
type Evidence struct {
	Path    string    `json:"path"`
	Kind    string    `json:"kind"`
	Tool    string    `json:"tool"`   // Read, Edit, Write, Bash, shell...
	Action  string    `json:"action"` // read, write or command (a command named the path)
	Time    time.Time `json:"time"`
	Session string    `json:"session"` // the log file's name, to find it again
}

// sensitiveName recognizes key and credential files by name when no scan
// listed them: what an agent touched may no longer exist.
var sensitiveName = regexp.MustCompile(`(?i)(^\.env(\.[a-z0-9_-]+)?$|\.(pem|key|p12|pfx|jks|keystore|kdbx|ppk)$|^id_(rsa|ecdsa|ed25519|dsa)$|^\.netrc$|^\.git-credentials$|^credentials(\.json)?$|^\.pgpass$|^keyring\.json$|application_default_credentials\.json$)`)

// sensitiveKind names what a file is by its name.
func sensitiveKind(p string) string {
	b := strings.ToLower(filepath.Base(p))
	switch {
	case strings.HasPrefix(b, ".env"):
		return "environment file"
	case strings.HasPrefix(b, "id_") || strings.HasSuffix(b, ".ppk"):
		return "SSH private key"
	case strings.HasSuffix(b, ".key"):
		return "private key"
	case strings.HasSuffix(b, ".pem"):
		return "PEM key or certificate"
	case strings.HasSuffix(b, ".p12") || strings.HasSuffix(b, ".pfx") || strings.HasSuffix(b, ".jks") || strings.HasSuffix(b, ".keystore"):
		return "keystore"
	case strings.HasSuffix(b, ".kdbx"):
		return "password database"
	case b == "keyring.json":
		return "keyring"
	}
	return "credentials"
}

type logMatcher struct {
	home      string
	secrets   map[string]string // path: kind
	protected []string          // paths whose every file counts
}

// ProtectedFileKind is the kind of a file recorded from an agent's log only
// because it is in a protected path (not a key or credential file).
const ProtectedFileKind = "file in a protected path"

// match returns the kind of secret a path is, or "".
func (m logMatcher) match(p, cwd string) (string, string) {
	p = strings.Trim(p, `"'`)
	// $HOME and ${HOME} are the home, like ~.
	for _, h := range []string{"${HOME}", "$HOME"} {
		if rest, ok := strings.CutPrefix(p, h); ok && (rest == "" || rest[0] == '/') {
			p = "~" + rest
		}
	}
	if p == "" || strings.ContainsAny(p, "\n{}$") {
		return "", ""
	}
	if strings.ContainsAny(p, "*?") {
		return m.matchGlob(p, cwd)
	}
	bare := !strings.ContainsAny(p, `/\`)
	relative := false
	switch {
	case p == "~" || strings.HasPrefix(p, "~/"):
		p = filepath.Join(m.home, p[1:])
	case !filepath.IsAbs(p) && cwd != "":
		p, relative = filepath.Join(cwd, p), true
	case !filepath.IsAbs(p):
		return "", ""
	}
	p = filepath.Clean(p)
	// A relative word that names no existing file is likely a fragment of
	// the command ("/srv/k" + "eys/ca.key"): reporting a made-up path
	// would send a responder to the wrong file. Strong names still count.
	if relative {
		if _, err := os.Stat(p); err != nil && !strongName.MatchString(filepath.Base(p)) {
			if _, ok := m.secrets[p]; !ok {
				return "", ""
			}
		}
	}
	// A link to a key is the key: report the file it points to.
	if fi, err := os.Lstat(p); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		if real, err := filepath.EvalSymlinks(p); err == nil {
			p, bare = real, false
		}
	}
	if k, ok := m.secrets[p]; ok {
		return p, k
	}
	if plausibleSecret(p, bare) {
		return p, sensitiveKind(p)
	}
	// Any other file counts only inside a protected path, which an
	// administrator chose: elsewhere, what agents read is not recorded.
	if len(m.protected) > 0 && (Policy{ProtectedPaths: m.protected}).Protects(p, m.home) != "" {
		return p, ProtectedFileKind
	}
	return "", ""
}

// matchGlob handles a glob in a command (cat /srv/keys/*.key): it counts
// when its name part matches key or credential names (*.key, id_*) or a
// known secret, and is reported as written.
func (m logMatcher) matchGlob(p, cwd string) (string, string) {
	switch {
	case strings.HasPrefix(p, "~/"):
		p = filepath.Join(m.home, p[1:])
	case !filepath.IsAbs(p) && cwd != "":
		p = filepath.Join(cwd, p)
	case !filepath.IsAbs(p):
		return "", ""
	}
	p = filepath.Clean(p)
	if strings.ContainsAny(filepath.Dir(p), "*?") {
		return "", "" // globs in folder names: too broad to tell
	}
	for s, k := range m.secrets {
		if ok, _ := filepath.Match(p, s); ok {
			return p, k
		}
	}
	base := filepath.Base(p)
	for _, fill := range []string{"x", "rsa", "env"} {
		name := strings.NewReplacer("*", fill, "?", "x").Replace(base)
		if sensitiveName.MatchString(name) && plausibleSecret(filepath.Join(filepath.Dir(p), name), false) {
			return p, sensitiveKind(filepath.Join(filepath.Dir(p), name))
		}
	}
	return "", ""
}

// strongName are file names that are secrets wherever they appear, even
// as a bare word in a command.
var strongName = regexp.MustCompile(`(?i)^(\.env(\.[a-z0-9_-]+)?|id_(rsa|ecdsa|ed25519|dsa)|\.netrc|\.git-credentials|\.pgpass)$`)

// notSecretPEM are PEM files named as certificates or public keys.
var notSecretPEM = regexp.MustCompile(`(?i)(pub|cert|crt|chain|ca[._-]|bundle|root)`)

// plausibleSecret decides whether a path an agent used is a key or
// credential file by its name, without reading it. A folder never is; a
// bare word from a command (no folder in it) counts only for strong
// names or when the file exists, since code and templates are full of
// words like w.Content.Key.
func plausibleSecret(p string, bare bool) bool {
	b := filepath.Base(p)
	if !sensitiveName.MatchString(b) {
		return false
	}
	fi, err := os.Stat(p)
	if err == nil && fi.IsDir() {
		return false
	}
	if bare && err != nil && !strongName.MatchString(b) {
		return false
	}
	if strings.HasPrefix(b, ".") && !strongName.MatchString(b) && b != ".env" {
		return false // .Values.server.key: a template expression
	}
	lb := strings.ToLower(b)
	if strings.HasSuffix(lb, ".pem") && notSecretPEM.MatchString(strings.TrimSuffix(lb, ".pem")) {
		return false
	}
	if lb == "credentials" && filepath.Base(filepath.Dir(p)) != ".aws" {
		return false
	}
	return true
}

// pathWords are the words of a command that could be paths.
var pathWords = regexp.MustCompile(`[~./A-Za-z0-9_$][^\s;|&<>()'"]*`)

// commandPaths returns the secrets a command names. The command itself is
// not kept.
func (m logMatcher) commandPaths(cmd, cwd string) [][2]string {
	var out [][2]string
	seen := map[string]bool{}
	for _, w := range pathWords.FindAllString(cmd, -1) {
		if !strings.ContainsAny(w, "/.") {
			continue
		}
		if i := strings.IndexByte(w, '='); i >= 0 && !strings.HasPrefix(w, "/") {
			w = w[i+1:] // --key=path, VAR=path
		}
		if p, k := m.match(w, cwd); p != "" && !seen[p] {
			seen[p] = true
			out = append(out, [2]string{p, k})
		}
	}
	return out
}

var fileTools = map[string]string{
	"Read": "read", "NotebookRead": "read", "Edit": "write", "MultiEdit": "write", "Write": "write", "NotebookEdit": "write",
}

// claudeLogs reads Claude Code's session logs under
// ~/.claude/projects/*/*.jsonl.
func claudeLogs(m logMatcher, since time.Time) ([]Evidence, []string) {
	var out []Evidence
	var notes []string
	files, _ := filepath.Glob(filepath.Join(m.home, ".claude", "projects", "*", "*.jsonl"))
	for _, f := range files {
		if fi, err := os.Stat(f); err != nil || fi.ModTime().Before(since) {
			continue
		}
		err := eachLine(f, func(b []byte) {
			var e struct {
				Type      string    `json:"type"`
				Timestamp time.Time `json:"timestamp"`
				Cwd       string    `json:"cwd"`
				Message   struct {
					Content json.RawMessage `json:"content"`
				} `json:"message"`
			}
			if json.Unmarshal(b, &e) != nil || e.Type != "assistant" || e.Timestamp.Before(since) {
				return
			}
			var parts []struct {
				Type  string `json:"type"`
				Name  string `json:"name"`
				Input struct {
					FilePath     string `json:"file_path"`
					NotebookPath string `json:"notebook_path"`
					Command      string `json:"command"`
				} `json:"input"`
			}
			if json.Unmarshal(e.Message.Content, &parts) != nil {
				return
			}
			for _, p := range parts {
				if p.Type != "tool_use" {
					continue
				}
				ev := Evidence{Tool: p.Name, Time: e.Timestamp.UTC(), Session: filepath.Base(f)}
				if act, ok := fileTools[p.Name]; ok {
					fp := p.Input.FilePath
					if fp == "" {
						fp = p.Input.NotebookPath
					}
					if path, kind := m.match(fp, e.Cwd); path != "" {
						ev.Path, ev.Kind, ev.Action = path, kind, act
						out = append(out, ev)
					}
					continue
				}
				if p.Name == "Bash" && p.Input.Command != "" {
					for _, pk := range m.commandPaths(p.Input.Command, e.Cwd) {
						x := ev
						x.Path, x.Kind, x.Action = pk[0], pk[1], "command"
						out = append(out, x)
					}
				}
			}
		})
		if err != nil {
			notes = append(notes, f+": "+err.Error())
		}
	}
	return out, notes
}

// codexLogs reads Codex's session logs under ~/.codex/sessions/.
func codexLogs(m logMatcher, since time.Time) ([]Evidence, []string) {
	var out []Evidence
	var notes []string
	root := filepath.Join(m.home, ".codex", "sessions")
	filepath.WalkDir(root, func(f string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(f, ".jsonl") {
			return nil
		}
		if fi, err := d.Info(); err != nil || fi.ModTime().Before(since) {
			return nil
		}
		cwd := ""
		err = eachLine(f, func(b []byte) {
			var e struct {
				Timestamp time.Time `json:"timestamp"`
				Type      string    `json:"type"`
				Payload   struct {
					Type      string `json:"type"`
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
					Cwd       string `json:"cwd"`
					Action    struct {
						Command []string `json:"command"`
					} `json:"action"`
				} `json:"payload"`
			}
			if json.Unmarshal(b, &e) != nil {
				return
			}
			if e.Payload.Cwd != "" {
				cwd = e.Payload.Cwd
			}
			if e.Timestamp.Before(since) {
				return
			}
			var cmd []string
			switch e.Payload.Type {
			case "function_call":
				var args struct {
					Command json.RawMessage `json:"command"`
					Workdir string          `json:"workdir"`
					Input   string          `json:"input"` // apply_patch
				}
				if json.Unmarshal([]byte(e.Payload.Arguments), &args) != nil {
					return
				}
				var list []string
				var one string
				if json.Unmarshal(args.Command, &list) == nil {
					cmd = list
				} else if json.Unmarshal(args.Command, &one) == nil {
					cmd = []string{one}
				}
				if args.Workdir != "" {
					cwd = args.Workdir
				}
				if args.Input != "" {
					for _, line := range strings.Split(args.Input, "\n") {
						for _, pre := range []string{"*** Update File: ", "*** Add File: ", "*** Delete File: "} {
							if fp, ok := strings.CutPrefix(line, pre); ok {
								if p, k := m.match(strings.TrimSpace(fp), cwd); p != "" {
									out = append(out, Evidence{Path: p, Kind: k, Tool: e.Payload.Name, Action: "write", Time: e.Timestamp.UTC(), Session: filepath.Base(f)})
								}
							}
						}
					}
				}
			case "local_shell_call":
				cmd = e.Payload.Action.Command
			default:
				return
			}
			tool := e.Payload.Name
			if tool == "" {
				tool = "shell"
			}
			for _, pk := range m.commandPaths(strings.Join(cmd, " "), cwd) {
				out = append(out, Evidence{Path: pk[0], Kind: pk[1], Tool: tool, Action: "command", Time: e.Timestamp.UTC(), Session: filepath.Base(f)})
			}
		})
		if err != nil {
			notes = append(notes, f+": "+err.Error())
		}
		return nil
	})
	return out, notes
}

// eachLine calls fn for each line of a JSON Lines file, however long.
func eachLine(path string, fn func([]byte)) error {
	f, err := openRegular(path)
	if err != nil {
		return err
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 1<<20)
	for {
		line, err := r.ReadBytes('\n')
		if len(line) > 0 {
			fn(line)
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// evidence reads an agent's logs, when its family keeps them.
func evidence(a *Agent, secrets []Secret, protected []string, since time.Time) ([]Evidence, []string) {
	if a.Home == "" {
		return nil, nil
	}
	m := logMatcher{home: a.Home, secrets: map[string]string{}, protected: protected}
	for _, s := range secrets {
		m.secrets[s.Path] = s.Kind
	}
	var ev []Evidence
	var notes []string
	switch a.Family {
	case "claude-code":
		ev, notes = claudeLogs(m, since)
	case "codex":
		ev, notes = codexLogs(m, since)
	default:
		return nil, nil
	}
	sort.SliceStable(ev, func(i, j int) bool { return ev[i].Time.Before(ev[j].Time) })
	return ev, notes
}

// LogFamilies are the agents whose own logs agentwatch reads.
var LogFamilies = []string{"claude-code", "codex"}
