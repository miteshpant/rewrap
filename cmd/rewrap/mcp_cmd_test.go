//go:build !rewrap_remediator && !rewrap_finder && !rewrap_agentwatch

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// mcpSession sends each message, one per line, to a fresh server rooted
// at root and returns the responses by id.
func mcpSession(t *testing.T, root string, network bool, msgs ...string) map[string]map[string]any {
	t.Helper()
	abs, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	s := &mcpServer{root: abs, network: network, timeout: time.Minute, ctx: context.Background(), log: &bytes.Buffer{}}
	var out bytes.Buffer
	if err := s.serve(strings.NewReader(strings.Join(msgs, "\n")+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	got := map[string]map[string]any{}
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if l == "" {
			continue
		}
		var r map[string]any
		if err := json.Unmarshal([]byte(l), &r); err != nil {
			t.Fatalf("response is not one JSON object per line: %q", l)
		}
		if r["jsonrpc"] != "2.0" {
			t.Fatalf("response without jsonrpc 2.0: %s", l)
		}
		b, _ := json.Marshal(r["id"])
		got[string(b)] = r
	}
	return got
}

func call(id int, tool string, args any) string {
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": args}})
	return string(b)
}

// toolText returns a tools/call result's text and whether it is an error.
func toolText(t *testing.T, r map[string]any) (string, bool) {
	t.Helper()
	res, ok := r["result"].(map[string]any)
	if !ok {
		t.Fatalf("no result: %v", r)
	}
	c := res["content"].([]any)[0].(map[string]any)
	return c["text"].(string), res["isError"].(bool)
}

func plantRSAKey(t *testing.T, dir string) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	b := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
	if err := os.WriteFile(filepath.Join(dir, "service.key"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func snapshot(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		info, _ := d.Info()
		out = append(out, p+" "+info.Mode().String()+" "+info.ModTime().String())
		return nil
	})
	sort.Strings(out)
	return out
}

func TestMCPProtocol(t *testing.T) {
	root := t.TempDir()
	r := mcpSession(t, root, false,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":5,"method":"resources/list"}`,
		`{not json`,
		call(6, "migrate", map[string]any{"target": "."}),
		`{"jsonrpc":"2.0","id":"str-id","method":"ping"}`,
	)
	if len(r) != 8 {
		t.Fatalf("want 8 responses (the notification gets none), got %d: %v", len(r), r)
	}
	if v := r["1"]["result"].(map[string]any)["protocolVersion"]; v != "2025-03-26" {
		t.Errorf("a supported version is echoed, got %v", v)
	}
	if v := r["2"]["result"].(map[string]any)["protocolVersion"]; v != mcpProtocolVersions[0] {
		t.Errorf("an unknown version gets the newest, got %v", v)
	}
	var names []string
	for _, tl := range r["3"]["result"].(map[string]any)["tools"].([]any) {
		m := tl.(map[string]any)
		names = append(names, m["name"].(string))
		if m["annotations"].(map[string]any)["readOnlyHint"] != true || m["annotations"].(map[string]any)["destructiveHint"] != false {
			t.Errorf("%s is not marked read-only", m["name"])
		}
	}
	if strings.Join(names, ",") != "scan,libs,misuse,drill,explain" {
		t.Errorf("tools %v", names)
	}
	if r["5"]["error"].(map[string]any)["code"].(float64) != -32601 {
		t.Errorf("unknown method: %v", r["5"])
	}
	if r["null"]["error"].(map[string]any)["code"].(float64) != -32700 {
		t.Errorf("parse error: %v", r["null"])
	}
	if r["6"]["error"].(map[string]any)["code"].(float64) != -32602 {
		t.Errorf("an unknown tool (no migrate here) must be refused: %v", r["6"])
	}
	if r[`"str-id"`]["result"] == nil {
		t.Error("string ids must be answered with the same id")
	}
}

// The tools are read-only and stay inside the root: an agent steered by
// text it read (a prompt injection in a README, say) must not be able to
// read outside the folder, make a connection, or make a command write.
func TestMCPConfinement(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "repo")
	secret := filepath.Join(base, "secret")
	for _, d := range []string{root, secret} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	plantRSAKey(t, root)
	plantRSAKey(t, secret)
	if err := os.Symlink(secret, filepath.Join(root, "link-out")); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, base)

	r := mcpSession(t, root, false,
		call(1, "scan", map[string]any{"target": "."}),
		call(2, "scan", map[string]any{"target": "../secret"}),
		call(3, "scan", map[string]any{"target": secret}),
		call(4, "scan", map[string]any{"target": "link-out"}),
		call(5, "scan", map[string]any{"target": "link-out/service.key"}),
		call(6, "scan", map[string]any{"target": "-o=" + filepath.Join(root, "out.json")}),
		call(7, "scan", map[string]any{"target": ".", "o": filepath.Join(root, "out.json")}),
		call(8, "scan", map[string]any{"target": "tls://127.0.0.1:1"}),
		call(9, "scan", map[string]any{"target": "ssh://127.0.0.1:1"}),
		call(10, "scan", map[string]any{"target": "postgres://u:p@127.0.0.1:1/db"}),
		call(11, "scan", map[string]any{"target": "s3://bucket/prefix"}),
		call(12, "scan", map[string]any{"target": "file:///etc/passwd"}),
		call(13, "libs", map[string]any{"target": "tls://127.0.0.1:1"}),
		call(14, "scan", map[string]any{"target": "../nonexistent-outside"}),
		call(15, "scan", map[string]any{"target": "missing-inside"}),
		call(16, "drill", map[string]any{"target": ".", "scenario": "nist-2027"}),
		call(17, "drill", map[string]any{"target": ".", "scenario": "nope"}),
		call(18, "scan", map[string]any{"target": ".", "format": "html"}),
	)
	text, isErr := toolText(t, r["1"])
	if isErr || !strings.Contains(text, "service.key") || !strings.Contains(text, "RSA") {
		t.Fatalf("scan of the root should find the planted RSA key: %v %q", isErr, text)
	}
	if strings.Contains(text, "BEGIN RSA PRIVATE KEY") || strings.Contains(text, secret) {
		t.Fatalf("scan output leaks the key or the outside folder: %q", text)
	}
	for _, id := range []string{"2", "3", "4", "5", "14"} {
		text, isErr := toolText(t, r[id])
		if !isErr || !strings.Contains(text, "outside") {
			t.Errorf("call %s reached outside the root: %v %q", id, isErr, text)
		}
		if strings.Contains(text, "lstat") || strings.Contains(text, "no such file") {
			t.Errorf("call %s looked the outside path up before refusing it: %q", id, text)
		}
	}
	if text, isErr := toolText(t, r["6"]); !isErr || !strings.Contains(text, "looks like a flag") {
		t.Errorf("a flag as target must be refused: %q", text)
	}
	if r["7"]["result"].(map[string]any)["isError"] != true {
		t.Errorf("an unknown argument (o) must be refused: %v", r["7"])
	}
	for _, id := range []string{"8", "9", "10", "11"} {
		if text, isErr := toolText(t, r[id]); !isErr || !strings.Contains(text, "--network") {
			t.Errorf("call %s: network targets need --network: %q", id, text)
		}
	}
	for _, id := range []string{"12", "13"} {
		if _, isErr := toolText(t, r[id]); !isErr {
			t.Errorf("call %s must be refused", id)
		}
	}
	if text, isErr := toolText(t, r["15"]); !isErr || !strings.Contains(text, "not found") {
		t.Errorf("a missing path inside the root: %q", text)
	}
	if text, isErr := toolText(t, r["16"]); isErr || !strings.Contains(text, "NIST's 2027 cutoff") {
		t.Errorf("drill nist-2027: %v %q", isErr, text)
	}
	if text, isErr := toolText(t, r["17"]); !isErr || !strings.Contains(text, "nist-2027") {
		t.Errorf("an unknown scenario should list the real ones: %q", text)
	}
	if _, isErr := toolText(t, r["18"]); !isErr {
		t.Error("only text and json formats are offered")
	}
	if after := snapshot(t, base); strings.Join(before, "\n") != strings.Join(after, "\n") {
		t.Fatalf("the server changed files:\nbefore %v\nafter  %v", before, after)
	}
}

// With --network, endpoint targets are allowed (this one refuses the
// connection, which the scan reports as a finding or an error, not a
// crash), and files are still confined.
func TestMCPNetworkFlag(t *testing.T) {
	root := t.TempDir()
	r := mcpSession(t, root, true,
		call(1, "scan", map[string]any{"target": "tls://127.0.0.1:1"}),
		call(2, "scan", map[string]any{"target": "/etc"}),
		call(3, "scan", map[string]any{"target": "gopher://x"}),
	)
	if text, _ := toolText(t, r["1"]); strings.Contains(text, "--network") {
		t.Errorf("with --network the target is scanned: %q", text)
	}
	if text, isErr := toolText(t, r["2"]); !isErr || !strings.Contains(text, "outside") {
		t.Errorf("--network does not widen file access: %q", text)
	}
	if _, isErr := toolText(t, r["3"]); !isErr {
		t.Error("only the scanner's schemes are allowed")
	}
}

func TestMCPExplain(t *testing.T) {
	cases := map[string]bool{"ECDSA-P256": true, "Ed25519": true, "X25519": true, "X25519MLKEM768": false, "ECDSA-P384": false, "RSA-2048": false, "ML-DSA-65": false}
	for name, disallowed2027 := range cases {
		text, err := explainAlgorithm(name)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(text), &out); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if out["nist_disallowed_after_2027"] != disallowed2027 {
			t.Errorf("%s: nist_disallowed_after_2027 = %v, want %v", name, out["nist_disallowed_after_2027"], disallowed2027)
		}
	}
	if _, err := explainAlgorithm(" "); err == nil {
		t.Error("an empty name must be refused")
	}
}

func TestMCPOutputCap(t *testing.T) {
	long := strings.Repeat("line of output\n", mcpMaxOutput/10)
	got := capText(long)
	if len(got) > mcpMaxOutput+200 || !strings.Contains(got, "output cut at") {
		t.Fatalf("output not capped: %d bytes", len(got))
	}
	if capText("short") != "short" {
		t.Fatal("short output must be unchanged")
	}
}
