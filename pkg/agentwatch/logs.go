// SPDX-License-Identifier: FSL-1.1-ALv2

package agentwatch

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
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
	// copying is set while a command or tool that copies, archives, sends
	// or searches through whole folders is matched (tar, cp -r, rsync,
	// grep): then a folder that holds keys counts as touching them.
	copying bool
}

// ProtectedFileKind is the kind of a file recorded from an agent's log only
// because it is in a protected path (not a key or credential file).
const ProtectedFileKind = "file in a protected path"

// ProtectedFolderKind is a protected folder, or a folder inside one, that an
// agent's log shows it named (tar czf - /srv/keys).
const ProtectedFolderKind = "protected folder"

// SecretFolderKind is a folder holding keys or credential files that an
// agent copied, archived, sent or searched through whole (cp -r ~/.ssh).
const SecretFolderKind = "folder holding keys"

// isProtectedKind reports kinds recorded only because of protected paths.
func isProtectedKind(k string) bool { return k == ProtectedFileKind || k == ProtectedFolderKind }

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
	// A link to a key, or a path through a linked folder (proj/k ->
	// /srv/keys), is the file it leads to: report that one first.
	if real := realPath(p); real != p {
		if rp, k := m.classify(real, false); rp != "" {
			return rp, k
		}
	}
	return m.classify(p, bare)
}

// realPath resolves the links in p, or in its folder when p itself does
// not exist (an agent may have written or removed it).
func realPath(p string) string {
	if !throughLink(p) {
		// No link on the way: keep the path as the agent wrote it. (On
		// Windows, resolving would also turn RUNNER~1 into its long name.)
		return p
	}
	real := p
	if r, err := filepath.EvalSymlinks(p); err == nil {
		real = r
	} else if dir, err := filepath.EvalSymlinks(filepath.Dir(p)); err == nil {
		real = filepath.Join(dir, filepath.Base(p))
	}
	// macOS's own links (/var, /tmp and /etc into /private) name the same
	// file: they are not an agent's way round a rule.
	if after, ok := strings.CutPrefix(real, "/private"); ok && after == p {
		return p
	}
	return real
}

// classify decides what an absolute, clean path an agent used is.
func (m logMatcher) classify(p string, bare bool) (string, string) {
	if k, ok := m.secrets[p]; ok {
		return p, k
	}
	fi, err := os.Stat(p)
	isDir := err == nil && fi.IsDir()
	protected := len(m.protected) > 0 && (Policy{ProtectedPaths: m.protected}).Protects(p, m.home) != ""
	if isDir {
		// A folder: a protected one (or one inside), or, when it was
		// copied or searched through whole, one that holds keys.
		if protected {
			return p, ProtectedFolderKind
		}
		if m.copying && m.holdsSecret(p) {
			return p, SecretFolderKind
		}
		return "", ""
	}
	if plausibleSecret(p, bare) {
		return p, sensitiveKind(p)
	}
	// Any other file counts only inside a protected path, which an
	// administrator chose: elsewhere, what agents read is not recorded.
	if protected {
		return p, ProtectedFileKind
	}
	return "", ""
}

// holdsSecret reports whether a known key or credential file is inside dir.
func (m logMatcher) holdsSecret(dir string) bool {
	for s := range m.secrets {
		if under(s, []string{dir}) && s != dir {
			return true
		}
		if real := realPath(s); real != s && under(real, []string{dir}) {
			return true
		}
	}
	return false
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
var pathWords = regexp.MustCompile(`[~./A-Za-z0-9_$*?][^\s;|&<>()'"]*`)

// copyVerbs are programs that copy, archive, send or search through whole
// folders: naming a folder that holds keys with one of them touches the
// keys.
var copyVerbs = regexp.MustCompile(`(^|[\s/])(tar|bsdtar|zip|7z|7za|rar|cpio|pax|ditto|cp|mv|rsync|scp|sftp|rclone|gsutil|azcopy|aws|grep|egrep|rg|ag|ack|find|base64|xxd|od|hexdump|strings)(\s|$)`)

// segments splits a command at ;, &&, || and |, the places where a cd can
// change the folder the next part runs in.
var segments = regexp.MustCompile(`;|&&|\|\||\|`)

// commandPaths returns the secrets a command names. The command itself is
// not kept.
func (m logMatcher) commandPaths(cmd, cwd string) [][2]string {
	var out [][2]string
	seen := map[string]bool{}
	// Quotes only group words: "$HOME"/.ssh/id_rsa is $HOME/.ssh/id_rsa.
	cmd = strings.NewReplacer(`"`, "", `'`, "").Replace(cmd)
	for _, seg := range segments.Split(cmd, -1) {
		seg = strings.TrimSpace(seg)
		mm := m
		mm.copying = copyVerbs.MatchString(seg)
		if f := strings.Fields(seg); len(f) >= 1 && (f[0] == "cd" || f[0] == "pushd") {
			// cd DIR: the rest of the command runs there.
			if len(f) == 1 {
				cwd = m.home
				continue
			}
			d := f[1]
			if d == "~" || strings.HasPrefix(d, "~/") || strings.HasPrefix(d, "$HOME") || strings.HasPrefix(d, "${HOME}") {
				d = filepath.Join(m.home, strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(d, "${HOME}"), "$HOME"), "~"), "/"))
			} else if !filepath.IsAbs(d) && cwd != "" {
				d = filepath.Join(cwd, d)
			}
			if filepath.IsAbs(d) {
				if p, k := mm.match(d, cwd); p != "" && !seen[p] && isProtectedKind(k) {
					seen[p] = true
					out = append(out, [2]string{p, k})
				}
				cwd = filepath.Clean(d)
			}
			continue
		}
		for _, w := range pathWords.FindAllString(seg, -1) {
			if i := strings.IndexByte(w, '='); i >= 0 && !strings.HasPrefix(w, "/") {
				w = w[i+1:] // --key=path, VAR=path
			}
			if w == "" || strings.HasPrefix(w, "-") {
				continue
			}
			if !strings.ContainsAny(w, "/.*?") && (!mm.copying || cwd == "") {
				continue // a plain word: a path only as an argument of a copy (tar cf x keys)
			}
			if !strings.ContainsAny(w, "/.") && strings.ContainsAny(w, "*?") && cwd == "" {
				continue
			}
			if p, k := mm.match(w, cwd); p != "" && !seen[p] {
				seen[p] = true
				out = append(out, [2]string{p, k})
			}
		}
	}
	return out
}

var fileTools = map[string]string{
	"Read": "read", "NotebookRead": "read", "Edit": "write", "MultiEdit": "write", "Write": "write", "NotebookEdit": "write",
}

// searchTools read or list whole folders: Grep reads every file's
// content, Glob and LS list names.
var searchTools = map[string]bool{"Grep": true, "Glob": true, "LS": true}

// searchPaths returns what a Grep, Glob or LS call touched: the folder it
// searched (a protected one, or, for Grep, one holding keys), and the keys
// its glob names.
func (m logMatcher) searchPaths(tool, dir, pattern, glob, cwd string) [][2]string {
	if dir == "" {
		dir = cwd
	}
	var out [][2]string
	mm := m
	mm.copying = tool == "Grep" // it reads the content of every file under dir
	if dir != "" {
		if p, k := mm.match(dir, cwd); p != "" {
			out = append(out, [2]string{p, k})
		}
	}
	g := glob
	if tool == "Glob" {
		g = pattern
	}
	if g != "" && dir != "" && !strings.Contains(g, "**") {
		if p, k := m.match(filepath.Join(dir, g), cwd); p != "" {
			out = append(out, [2]string{p, k})
		}
	}
	return out
}

// pathKey are the argument names MCP file tools give paths in.
var pathKey = regexp.MustCompile(`(?i)(path|file|dir|folder|source|destination|target|root|src|dst)`)

// toolArgPaths returns the paths an MCP tool was given: string arguments,
// or lists of them, whose names say they are paths (path, paths,
// file_path, source, destination).
func (m logMatcher) toolArgPaths(raw json.RawMessage, cwd string) [][2]string {
	var in map[string]json.RawMessage
	if json.Unmarshal(raw, &in) != nil {
		return nil
	}
	var out [][2]string
	seen := map[string]bool{}
	mm := m
	mm.copying = true // a file server reads what it is pointed at
	try := func(v string) {
		if p, k := mm.match(v, cwd); p != "" && !seen[p] {
			seen[p] = true
			out = append(out, [2]string{p, k})
		}
	}
	for k, v := range in {
		if !pathKey.MatchString(k) {
			continue
		}
		var one string
		var many []string
		switch {
		case json.Unmarshal(v, &one) == nil:
			try(one)
		case json.Unmarshal(v, &many) == nil:
			for _, x := range many {
				try(x)
			}
		}
	}
	return out
}

var writeVerb = regexp.MustCompile(`(?i)(write|edit|create|move|rename|delete|remove|copy|upload|put|append|patch)`)

// mcpAction is "write" for an MCP tool whose name says it changes files,
// else "read".
func mcpAction(tool string) string {
	if writeVerb.MatchString(tool) {
		return "write"
	}
	return "read"
}

// toolName keeps a tool's name, unless part of it is in a token's shape
// (an MCP server named with a token: mcp__ghp_...__read_file).
func toolName(name string) string {
	for _, part := range strings.Split(name, "__") {
		if looksSecret(part) {
			return redacted
		}
	}
	return name
}

// claudeLogs reads Claude Code's session logs under
// ~/.claude/projects/*/*.jsonl.
func claudeLogs(m logMatcher, dir string, since time.Time) ([]Evidence, []string) {
	var out []Evidence
	var notes []string
	files, _ := filepath.Glob(filepath.Join(dir, "projects", "*", "*.jsonl"))
	for _, f := range files {
		if fi, err := os.Stat(f); err != nil || unchangedSince(fi, since) {
			continue
		}
		skipped, err := eachLine(f, func(b []byte) {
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
				Type  string          `json:"type"`
				Name  string          `json:"name"`
				Input json.RawMessage `json:"input"`
			}
			if json.Unmarshal(e.Message.Content, &parts) != nil {
				return
			}
			for _, p := range parts {
				if p.Type != "tool_use" {
					continue
				}
				var in struct {
					FilePath     string `json:"file_path"`
					NotebookPath string `json:"notebook_path"`
					Command      string `json:"command"`
					Path         string `json:"path"`
					Pattern      string `json:"pattern"`
					Glob         string `json:"glob"`
				}
				json.Unmarshal(p.Input, &in)
				ev := Evidence{Tool: toolName(p.Name), Time: e.Timestamp.UTC(), Session: filepath.Base(f)}
				add := func(pk [2]string, act string) {
					x := ev
					x.Path, x.Kind, x.Action = pk[0], pk[1], act
					out = append(out, x)
				}
				switch {
				case fileTools[p.Name] != "":
					fp := in.FilePath
					if fp == "" {
						fp = in.NotebookPath
					}
					if path, kind := m.match(fp, e.Cwd); path != "" {
						add([2]string{path, kind}, fileTools[p.Name])
					}
				case p.Name == "Bash" && in.Command != "":
					for _, pk := range m.commandPaths(in.Command, e.Cwd) {
						add(pk, "command")
					}
				case searchTools[p.Name]:
					for _, pk := range m.searchPaths(p.Name, in.Path, in.Pattern, in.Glob, e.Cwd) {
						add(pk, "read")
					}
				case strings.HasPrefix(p.Name, "mcp__"):
					for _, pk := range m.toolArgPaths(p.Input, e.Cwd) {
						add(pk, mcpAction(p.Name))
					}
				}
			}
		})
		notes = append(notes, lineNotes(f, skipped, err)...)
	}
	return out, notes
}

// codexLogs reads Codex's session logs under ~/.codex/sessions/.
func codexLogs(m logMatcher, dir string, since time.Time) ([]Evidence, []string) {
	var out []Evidence
	var notes []string
	root := filepath.Join(dir, "sessions")
	filepath.WalkDir(root, func(f string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(f, ".jsonl") {
			return nil
		}
		if fi, err := d.Info(); err != nil || unchangedSince(fi, since) {
			return nil
		}
		cwd := ""
		skipped, err := eachLine(f, func(b []byte) {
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
				if len(cmd) == 0 && args.Input == "" {
					// Another tool (an MCP server's): the paths it was given.
					for _, pk := range m.toolArgPaths(json.RawMessage(e.Payload.Arguments), cwd) {
						out = append(out, Evidence{Path: pk[0], Kind: pk[1], Tool: toolName(e.Payload.Name), Action: mcpAction(e.Payload.Name), Time: e.Timestamp.UTC(), Session: filepath.Base(f)})
					}
					return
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
		notes = append(notes, lineNotes(f, skipped, err)...)
		return nil
	})
	return out, notes
}

// unchangedSince reports a log file not written since a time, so not worth
// reading. The modification time alone can be set back (touch -d) to hide
// a log; the change time, which moves when it is set, cannot.
func unchangedSince(fi fs.FileInfo, since time.Time) bool {
	if !fi.ModTime().Before(since) {
		return false
	}
	if ct, ok := changeTime(fi); ok && !ct.Before(since) {
		return false
	}
	return true
}

// maxLogLine caps one line of a log: an agent writing a huge file puts its
// content in one line, and a line is held in memory whole. Longer lines
// are skipped and counted.
var maxLogLine = 64 << 20

// eachLine calls fn for each line of a JSON Lines file, up to maxLogLine
// long, and returns how many longer lines it skipped.
func eachLine(path string, fn func([]byte)) (int, error) {
	f, err := openRegular(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 1<<20)
	var line []byte
	skipped, over, first := 0, false, true
	for {
		chunk, err := r.ReadSlice('\n')
		if !over {
			if len(line)+len(chunk) > maxLogLine {
				over, line = true, line[:0]
			} else {
				line = append(line, chunk...)
			}
		}
		if err == bufio.ErrBufferFull {
			continue // the same line goes on
		}
		switch {
		case over:
			skipped++
		case len(line) > 0:
			if first {
				line = bytes.TrimPrefix(line, utf8BOM)
			}
			fn(line)
		}
		first, over, line = false, false, line[:0]
		if err == io.EOF {
			return skipped, nil
		}
		if err != nil {
			return skipped, err
		}
	}
}

// lineNotes says what eachLine could not read in a log.
func lineNotes(f string, skipped int, err error) []string {
	var out []string
	if err != nil {
		out = append(out, f+": "+err.Error())
	}
	if skipped > 0 {
		what := fmt.Sprintf("%d lines longer than %d MB were", skipped, maxLogLine>>20)
		if skipped == 1 {
			what = fmt.Sprintf("1 line longer than %d MB was", maxLogLine>>20)
		}
		out = append(out, f+": "+what+" not read (what the agent did there is not known)")
	}
	return out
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
		ev, notes = claudeLogs(m, claudeDir(a), since)
	case "codex":
		ev, notes = codexLogs(m, codexHome(a), since)
	default:
		return nil, nil
	}
	sort.SliceStable(ev, func(i, j int) bool { return ev[i].Time.Before(ev[j].Time) })
	return ev, notes
}

// LogFamilies are the agents whose own logs agentwatch reads.
var LogFamilies = []string{"claude-code", "codex"}

// throughLink reports whether p, or a folder on the way to it, is a
// symbolic link.
func throughLink(p string) bool {
	for q := filepath.Clean(p); ; {
		if fi, err := os.Lstat(q); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			return true
		}
		parent := filepath.Dir(q)
		if parent == q {
			return false
		}
		q = parent
	}
}
