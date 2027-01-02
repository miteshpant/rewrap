//go:build !rewrap_remediator && !rewrap_finder && !rewrap_agentwatch

package main

// rewrap mcp / rewrap-scanner mcp: a Model Context Protocol server over
// standard input and output, so an AI agent (Claude Code, Cursor, Codex...)
// can ask Rewrap where the quantum-vulnerable cryptography is. It runs
// Rewrap's own read-only commands in this process and returns what they
// print. It writes nothing, changes nothing it reads, and by default:
//
//   - reads only inside one folder (--root, the current folder if not given),
//     with symbolic links resolved, so a prompt cannot point it at ~/.ssh;
//   - makes no network connection: tls://, ssh://, s3:// and database
//     targets need --network.
//
// The protocol is JSON-RPC 2.0, one message per line (MCP's stdio
// transport). Only the tool methods are served; logs go to standard error.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/miteshpant/rewrap"
	"github.com/miteshpant/rewrap/pkg/agility"
	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/plan"
	"github.com/miteshpant/rewrap/pkg/scan"
)

func init() { register("mcp", cmdMCP) }

// mcpProtocolVersions are the MCP versions this server speaks, newest first.
var mcpProtocolVersions = []string{"2025-06-18", "2025-03-26", "2024-11-05"}

// mcpMaxOutput caps a tool's text, so one large scan cannot flood the
// agent's context; the rest is summarized by a note.
const mcpMaxOutput = 100_000

type mcpServer struct {
	root    string // resolved; every path must stay inside it
	network bool
	timeout time.Duration
	ctx     context.Context
	log     io.Writer
}

func cmdMCP(e *env, args []string) error {
	fs := newFlags(e, "mcp")
	root := fs.String("root", "", "the only folder the tools may read, with symbolic links resolved (default: the current folder)")
	network := fs.Bool("network", false, "allow tls://, ssh://, s3:// and database targets (handshakes and read requests only)")
	timeout := fs.Duration("timeout", 5*time.Minute, "longest one tool call may run")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	r := *root
	if r == "" {
		var err error
		if r, err = os.Getwd(); err != nil {
			return err
		}
	}
	abs, err := filepath.Abs(r)
	if err != nil {
		return err
	}
	if abs, err = filepath.EvalSymlinks(abs); err != nil {
		return fmt.Errorf("--root %s: %w", r, err)
	}
	s := &mcpServer{root: abs, network: *network, timeout: *timeout, ctx: e.ctx, log: e.stderr}
	if s.ctx == nil {
		s.ctx = context.Background()
	}
	fmt.Fprintf(e.stderr, "%s mcp: serving on standard input and output; reads only %s; network %s\n",
		progName, abs, map[bool]string{true: "allowed", false: "off (use --network)"}[*network])
	return s.serve(e.stdin, e.stdout)
}

type mcpRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *mcpError       `json:"error,omitempty"`
}

func (s *mcpServer) serve(in io.Reader, out io.Writer) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64*1024), 16<<20)
	enc := json.NewEncoder(out)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		resp := s.handle(line)
		if resp == nil {
			continue // a notification
		}
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return sc.Err()
}

func (s *mcpServer) handle(line []byte) *mcpResponse {
	var req mcpRequest
	if err := json.Unmarshal(line, &req); err != nil {
		return &mcpResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &mcpError{-32700, "parse error: " + err.Error()}}
	}
	if len(req.ID) == 0 || string(req.ID) == "null" {
		return nil // notifications (notifications/initialized, cancelled...) need no answer
	}
	resp := &mcpResponse{JSONRPC: "2.0", ID: req.ID}
	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		v := mcpProtocolVersions[0]
		if slices.Contains(mcpProtocolVersions, p.ProtocolVersion) {
			v = p.ProtocolVersion
		}
		resp.Result = map[string]any{
			"protocolVersion": v,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": progName, "version": rewrap.Version},
			"instructions": "Rewrap finds cryptography a quantum computer will break (RSA, elliptic curves, Diffie-Hellman) and rates it. " +
				"Every tool is read-only: it needs no keys, decrypts nothing and changes nothing. Paths must be inside " + s.root + ".",
		}
	case "ping":
		resp.Result = map[string]any{}
	case "tools/list":
		resp.Result = map[string]any{"tools": s.tools()}
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			resp.Error = &mcpError{-32602, "invalid params: " + err.Error()}
			break
		}
		text, err := s.call(p.Name, p.Arguments)
		if errors.Is(err, errUnknownTool) {
			resp.Error = &mcpError{-32602, err.Error()}
			break
		}
		isErr := err != nil
		if isErr {
			text = strings.TrimSpace(text + "\n" + err.Error())
		}
		resp.Result = map[string]any{"content": []map[string]any{{"type": "text", "text": capText(text)}}, "isError": isErr}
	default:
		resp.Error = &mcpError{-32601, "method not found: " + req.Method}
	}
	return resp
}

func capText(t string) string {
	if len(t) <= mcpMaxOutput {
		return t
	}
	cut := t[:mcpMaxOutput]
	if i := strings.LastIndexByte(cut, '\n'); i > 0 {
		cut = cut[:i]
	}
	return cut + fmt.Sprintf("\n… output cut at %d of %d bytes; scan a smaller folder, or run the command itself for the full report.", len(cut), len(t))
}

func (s *mcpServer) tools() []map[string]any {
	target := map[string]any{"type": "string", "description": "A file or folder inside " + s.root + " (relative paths are taken from there)" +
		map[bool]string{true: ", or tls://host[:port], ssh://host[:port], s3://bucket/prefix, postgres://… or mysql://…", false: ""}[s.network]}
	var scenarios []string
	for _, sc := range agility.Builtins() {
		scenarios = append(scenarios, sc.ID)
	}
	ro := map[string]any{"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": s.network}
	local := map[string]any{"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false}
	obj := func(props map[string]any, req ...string) map[string]any {
		return map[string]any{"type": "object", "properties": props, "required": req, "additionalProperties": false}
	}
	return []map[string]any{
		{"name": "scan", "title": "Find quantum-vulnerable cryptography",
			"description": "Scan a file or folder (keys, certificates, encrypted files, archives, code, configuration)" +
				map[bool]string{true: " or an endpoint", false: ""}[s.network] +
				" and report each finding with its algorithm and risk, ranked by what to fix first. Read-only.",
			"inputSchema": obj(map[string]any{"target": target,
				"format": map[string]any{"type": "string", "enum": []string{"text", "json"}, "description": "text (default) or json"}}, "target"),
			"annotations": ro},
		{"name": "libs", "title": "Find cryptographic libraries",
			"description": "Find OpenSSL, BoringSSL, LibreSSL, wolfSSL, GnuTLS, Mbed TLS, Go and Bouncy Castle in binaries, root filesystems and image tarballs, with whether each version supports post-quantum key exchange.",
			"inputSchema": obj(map[string]any{"target": target}, "target"), "annotations": local},
		{"name": "misuse", "title": "Find cryptography misuse in code",
			"description": "Find static nonces, non-secure randomness for keys, disabled certificate checks, hard-coded keys, weak KDFs and ECB in Go, Python and Java code.",
			"inputSchema": obj(map[string]any{"target": target}, "target"), "annotations": local},
		{"name": "drill", "title": "Crypto-agility drill",
			"description": "Scan a target, then answer: if this scenario happened, what would have to change, in what order and how long would it take? " +
				"nist-2027 is NIST's cutoff for elliptic curves under 384 bits (P-256, X25519, Ed25519) after 2027.",
			"inputSchema": obj(map[string]any{"target": target,
				"scenario": map[string]any{"type": "string", "enum": scenarios, "description": "the scenario (default quantum)"},
				"params":   map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "scenario parameters, e.g. {\"library\": \"openssl\"} for library-flaw"}}, "target"),
			"annotations": ro},
		{"name": "explain", "title": "Explain an algorithm",
			"description": "How Rewrap rates one algorithm name (RSA-2048, ECDSA-P256, X25519MLKEM768...): quantum-vulnerable or not, its risk, what to use instead, and whether NIST's schedule of December 30, 2026 disallows it after 2027.",
			"inputSchema": obj(map[string]any{"algorithm": map[string]any{"type": "string"}}, "algorithm"), "annotations": local},
	}
}

var errUnknownTool = errors.New("unknown tool")

func (s *mcpServer) call(name string, raw json.RawMessage) (string, error) {
	var a struct {
		Target    string            `json:"target"`
		Format    string            `json:"format"`
		Scenario  string            `json:"scenario"`
		Params    map[string]string `json:"params"`
		Algorithm string            `json:"algorithm"`
	}
	if len(raw) > 0 && string(raw) != "null" {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
	}
	switch name {
	case "scan":
		t, err := s.target(a.Target, true)
		if err != nil {
			return "", err
		}
		f := a.Format
		if f == "" {
			f = "text"
		}
		if f != "text" && f != "json" {
			return "", fmt.Errorf("format must be text or json, not %q", f)
		}
		if f == "json" {
			return s.run("scan", "--format", "json", t)
		}
		return s.run("scan", t) // text is the scan's default output

	case "libs", "misuse":
		t, err := s.target(a.Target, false)
		if err != nil {
			return "", err
		}
		return s.run(name, t)
	case "drill":
		return s.drill(a.Target, a.Scenario, a.Params)
	case "explain":
		return explainAlgorithm(a.Algorithm)
	}
	return "", fmt.Errorf("%w %q: the tools are scan, libs, misuse, drill and explain", errUnknownTool, name)
}

// target checks a tool's target. A path must exist and resolve, symbolic
// links included, to s.root or below it; a URL needs --network and a scheme
// the scanner reads. Arguments that look like flags are refused, so a
// target cannot add "-o" and make the command write a file.
func (s *mcpServer) target(t string, urls bool) (string, error) {
	t = strings.TrimSpace(t)
	if t == "" {
		return "", errors.New("target is required")
	}
	if strings.HasPrefix(t, "-") {
		return "", fmt.Errorf("target %q looks like a flag", t)
	}
	if i := strings.Index(t, "://"); i > 0 && !strings.ContainsAny(t[:i], `/\`) {
		scheme := strings.ToLower(t[:i])
		if !urls {
			return "", fmt.Errorf("this tool reads files, not %s:// targets", scheme)
		}
		switch scheme {
		case "tls", "ssh", "s3", "postgres", "postgresql", "mysql":
		default:
			return "", fmt.Errorf("unsupported target scheme %s:// (tls, ssh, s3, postgres or mysql)", scheme)
		}
		if !s.network {
			return "", fmt.Errorf("%s:// targets need network access, which is off: start the server with --network to allow handshakes and read requests", scheme)
		}
		return t, nil
	}
	p := t
	if !filepath.IsAbs(p) {
		p = filepath.Join(s.root, p)
	}
	outside := fmt.Errorf("%s is outside %s, the only folder this server reads (start it with --root to choose another)", t, s.root)
	// Refuse on the path itself first, so nothing outside the root is
	// even looked up (an error would tell whether it exists).
	if !s.inside(filepath.Clean(p)) {
		return "", outside
	}
	resolved, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", fmt.Errorf("%s: not found inside %s", t, s.root)
	}
	if !s.inside(resolved) { // a symbolic link that leads out
		return "", outside
	}
	return resolved, nil
}

func (s *mcpServer) inside(p string) bool {
	rel, err := filepath.Rel(s.root, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// run runs one of Rewrap's read-only commands in this process and returns
// what it printed.
func (s *mcpServer) run(cmd string, args ...string) (string, error) {
	c, ok := commands[cmd]
	if !ok {
		return "", fmt.Errorf("%s has no %s command", progName, cmd)
	}
	ctx, cancel := context.WithTimeout(s.ctx, s.timeout)
	defer cancel()
	var out, errb bytes.Buffer
	err := c(&env{stdin: strings.NewReader(""), stdout: &out, stderr: &errb, ctx: ctx}, args)
	text := out.String()
	if msg := strings.TrimSpace(errb.String()); msg != "" {
		if text != "" {
			text += "\n"
		}
		text += msg
	}
	if err != nil {
		var ee exitError
		if errors.As(err, &ee) && ee.code == exitGate {
			err = nil // a threshold, not a failure
		}
	}
	return text, err
}

func (s *mcpServer) drill(target, scenario string, params map[string]string) (string, error) {
	if scenario == "" {
		scenario = "quantum"
	}
	sc, ok := agility.Builtin(scenario)
	if !ok {
		var ids []string
		for _, b := range agility.Builtins() {
			ids = append(ids, b.ID)
		}
		return "", fmt.Errorf("unknown scenario %q (%s)", scenario, strings.Join(ids, ", "))
	}
	t, err := s.target(target, true)
	if err != nil {
		return "", err
	}
	out, err := s.run("scan", "--format", "json", t)
	if err != nil {
		return out, err
	}
	var res scan.Result
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		return "", fmt.Errorf("reading the scan of %s: %w", target, err)
	}
	rep, err := agility.Run(slices.Values([]*scan.Result{&res}), &plan.Config{}, sc, agility.Options{Params: params, Now: time.Now()})
	if err != nil {
		return "", err
	}
	var b bytes.Buffer
	if err := rep.WriteText(&b); err != nil {
		return "", err
	}
	return b.String(), nil
}

func explainAlgorithm(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", errors.New("algorithm is required")
	}
	a := algo.Classify(name)
	out := map[string]any{"name": a.Name, "kind": a.Kind, "quantum_vulnerable": a.QuantumVulnerable, "risk": a.Risk}
	if a.Advice != "" {
		out["advice"] = a.Advice
	}
	if sc, ok := agility.Builtin("nist-2027"); ok {
		if m, err := sc.Bind(nil); err == nil {
			_, hit := m.Affected(scan.Finding{Algorithms: []algo.Info{a}})
			out["nist_disallowed_after_2027"] = hit
			if hit {
				out["nist"] = "An elliptic curve smaller than 384 bits: deprecated by NIST on December 30, 2026 and disallowed after December 31, 2027, except to verify signatures and recompute keys for data already protected."
			} else if a.QuantumVulnerable {
				out["nist"] = "Quantum-vulnerable: NIST deprecates RSA and the larger curves after 2028 and plans to disallow quantum-vulnerable public-key algorithms after 2032."
			}
		}
	}
	b, err := json.MarshalIndent(out, "", "  ")
	return string(b), err
}
