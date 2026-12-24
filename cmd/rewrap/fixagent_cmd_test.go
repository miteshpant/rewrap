//go:build !rewrap_scanner && !rewrap_finder && !rewrap_agentwatch && !rewrap_remediator

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFixCommand(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "nginx.conf")
	os.WriteFile(conf, []byte("server {\n  listen 443 ssl;\n  ssl_ecdh_curve X25519:prime256v1;\n}\n"), 0o640)
	os.WriteFile(filepath.Join(dir, "wrap.go"), []byte("package x\n\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n\nfunc K() { rsa.GenerateKey(rand.Reader, 2048) }\n"), 0o644)

	// A dry run shows the change and writes nothing.
	r := cli(t, "", "fix", dir)
	if r.code != 0 || !strings.Contains(r.stdout, "+  ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;") ||
		!strings.Contains(r.stdout, "1 fixed, 1 need a person") || !strings.Contains(r.stdout, "Nothing was written") {
		t.Fatalf("%+v", r)
	}
	if b, _ := os.ReadFile(conf); strings.Contains(string(b), "MLKEM") {
		t.Fatal("a dry run wrote the file")
	}

	// --write writes only the verified change, keeping permissions.
	patch := filepath.Join(t.TempDir(), "fix.diff")
	if r = cli(t, "", "fix", "--write", "--patch", patch, dir); r.code != 0 || !strings.Contains(r.stdout, "1 file(s) written") {
		t.Fatalf("%+v", r)
	}
	b, _ := os.ReadFile(conf)
	fi, _ := os.Stat(conf)
	if !strings.Contains(string(b), "X25519MLKEM768:X25519:prime256v1") || fi.Mode().Perm() != 0o640 {
		t.Fatalf("written %q %v", b, fi.Mode())
	}
	if d, _ := os.ReadFile(patch); !strings.HasPrefix(string(d), "--- a/nginx.conf") {
		t.Errorf("patch: %s", d)
	}
	if w, _ := os.ReadFile(filepath.Join(dir, "wrap.go")); strings.Contains(string(w), "mlkem") {
		t.Error("an unfixed file was changed")
	}

	// A model: what it sends, and that a bad answer is never written.
	var sent string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		sent += string(b)
		io.WriteString(w, `{"choices":[{"message":{"content":"Done.\n\n`+"```go\\npackage x\\n\\nimport _ \\\"golang.org/x/crypto/sha3\\\"\\n```"+`"}}]}`)
	}))
	defer srv.Close()
	t.Setenv("REWRAP_MODEL_API_KEY", "sk-local-test-key-000000000000")
	r = cli(t, "", "fix", "--json", "--write", "--model", "m", "--model-url", srv.URL, "--attempts", "2", dir)
	var res []struct {
		Path, Status, By string
		Attempts         int
		Problems         []string
	}
	if err := json.Unmarshal([]byte(r.stdout), &res); err != nil || r.code != 0 {
		t.Fatalf("%v %+v", err, r)
	}
	if len(res) != 1 || res[0].Path != "wrap.go" || res[0].Status != "needs person" || res[0].Attempts != 2 || res[0].By != "model:m" {
		t.Fatalf("%+v", res)
	}
	if w, _ := os.ReadFile(filepath.Join(dir, "wrap.go")); strings.Contains(string(w), "sha3") {
		t.Fatal("a refused change was written")
	}
	if strings.Contains(sent, "sk-local-test-key") {
		t.Fatal("the key was sent in a request body")
	}

	// The key is never a flag, and a key never goes over plain HTTP to
	// another machine.
	if r = cli(t, "", "fix", "--model", "m", "--model-url", "http://models.example.com/v1", dir); r.code != 2 {
		t.Fatalf("%+v", r)
	}
	if r = cli(t, "", "fix", "--model-key", "x", dir); r.code == 0 || !strings.Contains(r.stderr, "not defined") {
		t.Fatalf("--model-key accepted: %+v", r)
	}
	if r = cli(t, "", "fix", filepath.Join(dir, "nginx.conf")); r.code != 2 {
		t.Fatalf("a file accepted: %+v", r)
	}
}
