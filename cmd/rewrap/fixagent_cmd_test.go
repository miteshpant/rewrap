//go:build !rewrap_scanner && !rewrap_finder && !rewrap_agentwatch && !rewrap_remediator

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miteshpant/rewrap/pkg/migrateagent"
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

func TestFixPR(t *testing.T) {
	base := t.TempDir()
	git := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=T", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=T", "GIT_COMMITTER_EMAIL=t@example.com")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	remote, clone := filepath.Join(base, "r.git"), filepath.Join(base, "c")
	git(base, "init", "-q", "--bare", "-b", "main", remote)
	git(base, "clone", "-q", remote, clone)
	os.WriteFile(filepath.Join(clone, "nginx.conf"), []byte("ssl_ecdh_curve X25519;\n"), 0o644)
	git(clone, "checkout", "-q", "-b", "main")
	git(clone, "add", ".")
	git(clone, "commit", "-q", "-m", "init")
	git(clone, "push", "-q", "origin", "main")
	git(clone, "remote", "set-head", "origin", "main")

	var posts int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			io.WriteString(w, "[]")
			return
		}
		posts++
		io.WriteString(w, `{"html_url":"https://github.example/acme/svc/pull/7","number":7}`)
	}))
	defer srv.Close()

	t.Setenv("REWRAP_GITHUB_TOKEN", "")
	if r := cli(t, "", "fix", "--pr", "--forge", "github", "--forge-api", srv.URL, "--forge-repo", "acme/svc", clone); r.code != 2 || !strings.Contains(r.stderr, "no token") {
		t.Fatalf("no token: %+v", r)
	}
	t.Setenv("REWRAP_GITHUB_TOKEN", "ghs_test0123456789")
	if r := cli(t, "", "fix", "--pr", "--write", "--forge", "github", "--forge-api", srv.URL, "--forge-repo", "acme/svc", clone); r.code != 2 {
		t.Fatalf("--pr with --write: %+v", r)
	}
	r := cli(t, "", "fix", "--pr", "--forge", "github", "--forge-api", srv.URL, "--forge-repo", "acme/svc", clone)
	if r.code != 0 || posts != 1 || !strings.Contains(r.stdout, "opened: https://github.example/acme/svc/pull/7") || !strings.Contains(r.stdout, "never merges") {
		t.Fatalf("%+v", r)
	}
	if b, _ := os.ReadFile(filepath.Join(clone, "nginx.conf")); strings.Contains(string(b), "MLKEM") {
		t.Fatal("--pr changed the checkout")
	}
}

// The runbook's commands run as written once the placeholders are real
// key paths: the demo's data and keys.
func TestFixRunbookCommandsRun(t *testing.T) {
	base := t.TempDir()
	if r := cli(t, "", "demo", base); r.code != 0 {
		t.Fatalf("demo: %+v", r)
	}
	data, keys := filepath.Join(base, "data"), filepath.Join(base, "keys")
	rb := filepath.Join(t.TempDir(), "runbook.md")
	if r := cli(t, "", "fix", "--runbook", rb, data); r.code != 0 {
		t.Fatalf("%+v", r)
	}
	b, _ := os.ReadFile(rb)
	md := string(b)
	for _, want := range []string{"## 1. Stored data", "| RWP | 3 | yes", "| JWE | 2 | no", "## 2. Certificates and keys", "(expired)", "rewrap-remediator cert renew"} {
		if !strings.Contains(md, want) {
			t.Errorf("runbook lacks %q:\n%s", want, md)
		}
	}
	// No key material, only placeholders.
	if strings.Contains(md, "PRIVATE KEY") || strings.Contains(md, keys) {
		t.Error("the runbook names or holds keys")
	}
	// The plan line, with the demo's keys put in, runs and writes nothing.
	var plan string
	for _, l := range strings.Split(md, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "rewrap-remediator plan ") {
			plan = strings.TrimSpace(l)
		}
	}
	args := strings.Fields(strings.NewReplacer("<keyring.json>", filepath.Join(keys, "keyring.json"), "<private-key.asc>", filepath.Join(keys, "pgp-private.asc")).Replace(plan))[1:]
	if strings.Contains(strings.Join(args, " "), "<") {
		t.Fatalf("a placeholder the demo cannot fill: %v", args)
	}
	before, _ := os.ReadDir(filepath.Join(data, "archive"))
	if r := cli(t, "", args...); r.code != 0 {
		t.Fatalf("the runbook's plan command fails: %v\n%+v", args, r)
	}
	after, _ := os.ReadDir(filepath.Join(data, "archive"))
	if len(before) != len(after) {
		t.Error("plan wrote files")
	}
}

// --write never creates a file outside the folder, even when a folder on
// the new test's path is a link made after the change was checked.
func TestWriteRefusesLinkedFolder(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(dir, "keywrap.py"), []byte("x = 1\n"), 0o644)
	if err := os.Symlink(outside, filepath.Join(dir, "ext")); err != nil {
		t.Skip(err)
	}
	r := migrateagent.Result{Task: migrateagent.Task{Path: "keywrap.py"}, Before: []byte("x = 1\n"), After: []byte("x = 2\n"),
		NewFiles: map[string][]byte{"ext/test_keywrap.py": []byte("def test_x(): pass\n")}}
	if err := writeVerified(dir, r); err == nil {
		t.Fatal("a new test was written through a linked folder")
	}
	if _, err := os.Stat(filepath.Join(outside, "test_keywrap.py")); err == nil {
		t.Fatal("a file was created outside the folder")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "keywrap.py")); string(b) != "x = 1\n" {
		t.Fatal("the file was changed")
	}
	// The changed file itself behind a linked folder is refused too.
	os.WriteFile(filepath.Join(outside, "a.py"), []byte("x = 1\n"), 0o644)
	r = migrateagent.Result{Task: migrateagent.Task{Path: "ext/a.py"}, Before: []byte("x = 1\n"), After: []byte("x = 2\n")}
	if err := writeVerified(dir, r); err == nil {
		t.Fatal("a file was written through a linked folder")
	}
}

// Text from the repository or a model never reaches the terminal as
// control characters: a folder name with escape codes is shown escaped.
func TestFixOutputEscaped(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "a\x1b[2K\x1b[1Ab\u202e")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Skip(err)
	}
	os.WriteFile(filepath.Join(sub, "nginx.conf"), []byte("server {\n  listen 443 ssl;\n  ssl_ecdh_curve X25519:prime256v1;\n}\n"), 0o644)
	r := cli(t, "", "fix", dir)
	if r.code != 0 || !strings.Contains(r.stdout, "1 fixed") {
		t.Fatalf("%+v", r)
	}
	for _, out := range []string{r.stdout, r.stderr} {
		if strings.ContainsAny(out, "\x1b\u202e") {
			t.Fatalf("a control character reached the terminal: %q", out)
		}
	}
	if !strings.Contains(r.stdout, `a\x1b[2K\x1b[1Ab\u202e/nginx.conf`) {
		t.Errorf("the name is not shown escaped:\n%s", r.stdout)
	}
}
