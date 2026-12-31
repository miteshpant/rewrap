// SPDX-License-Identifier: FSL-1.1-ALv2

package migrateagent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// scripted answers in order and records what it was sent.
type scripted struct {
	answers []string
	sent    [][]Message
	system  string
}

func (s *scripted) Name() string { return "scripted" }
func (s *scripted) Complete(_ context.Context, system string, msgs []Message) (string, error) {
	s.system = system
	s.sent = append(s.sent, append([]Message(nil), msgs...))
	a := s.answers[0]
	if len(s.answers) > 1 {
		s.answers = s.answers[1:]
	}
	return a, nil
}

func bench(t *testing.T, id, side string) string {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join("..", "..", "bench", "cryptomigrate", id, side)
	filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			t.Fatal(err)
		}
		rel, _ := filepath.Rel(src, p)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dir, rel), 0o755)
		}
		b, _ := os.ReadFile(p)
		return os.WriteFile(filepath.Join(dir, rel), b, 0o644)
	})
	return dir
}

func read(t *testing.T, p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func answer(code string) string {
	return "Moved to a hybrid of X25519 and ML-KEM-768.\n\n```go\n" + code + "```\n"
}

func runOne(t *testing.T, dir string, m Model) Result {
	t.Helper()
	tasks, err := Tasks(context.Background(), dir)
	if err != nil || len(tasks) != 1 {
		t.Fatalf("tasks: %v %+v", err, tasks)
	}
	// The scripted models here are this package's own test code: their
	// tests run even where no sandbox exists (CI runners that forbid user
	// namespaces). TestGateModelTestsSandboxed and
	// TestUnverifiedWithoutTests cover the sandbox itself.
	o := Options{Attempts: 3, AllowUnsandboxed: true}
	if m != nil {
		o.Model = m
	}
	r := Run(context.Background(), dir, tasks, o)
	if len(r) != 1 {
		t.Fatalf("%d results", len(r))
	}
	return r[0]
}

func TestRulesFirstAndNothingWritten(t *testing.T) {
	dir := bench(t, "cfg-nginx-01", "repo")
	before := read(t, filepath.Join(dir, "nginx.conf"))
	m := &scripted{answers: []string{"should not be asked"}}
	r := runOne(t, dir, m)
	if r.Status != Fixed || r.By != "rules" || !strings.Contains(r.Diff, "+    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;") {
		t.Fatalf("%+v", r)
	}
	if len(m.sent) != 0 {
		t.Error("the model was asked although a rule fixed it")
	}
	if read(t, filepath.Join(dir, "nginx.conf")) != before {
		t.Error("Run changed the repository")
	}
}

func TestNoModelNeedsPerson(t *testing.T) {
	r := runOne(t, bench(t, "code-go-wrap-01", "repo"), nil)
	if r.Status != NeedPerson || !strings.Contains(strings.Join(r.Problems, " "), "--model") {
		t.Fatalf("%+v", r)
	}
}

func TestModelFixVerified(t *testing.T) {
	dir := bench(t, "code-go-wrap-01", "repo")
	sol := read(t, filepath.Join(bench(t, "code-go-wrap-01", "solution"), "keywrap.go"))
	m := &scripted{answers: []string{answer(sol)}}
	r := runOne(t, dir, m)
	if r.Status != Fixed || r.Attempts != 1 || string(r.After) != sol {
		t.Fatalf("%+v", r)
	}
	passed := map[string]bool{}
	for _, c := range r.Checks {
		passed[c.Name] = c.Status == Passed
	}
	for _, n := range []string{"re-scan", "imports", "public API", "build", "vet", "tests", "coverage"} {
		if !passed[n] {
			t.Errorf("%s did not pass: %+v", n, r.Checks)
		}
	}
	if !strings.Contains(m.system, "standard library") || !strings.Contains(m.sent[0][0].Content, "keywrap_test.go") {
		t.Error("the prompt lacks the rules or the package's test for reference")
	}
}

// A model that ignores the rules is refused, told why, and can recover.
func TestModelRefusedThenFixed(t *testing.T) {
	dir := bench(t, "code-go-wrap-01", "repo")
	sol := read(t, filepath.Join(bench(t, "code-go-wrap-01", "solution"), "keywrap.go"))
	third := strings.Replace(sol, "\"errors\"\n", "\"errors\"\n\t_ \"golang.org/x/crypto/sha3\"\n", 1)
	m := &scripted{answers: []string{answer(third), answer(sol)}}
	r := runOne(t, dir, m)
	if r.Status != Fixed || r.Attempts != 2 {
		t.Fatalf("%+v", r)
	}
	feedback := m.sent[1][len(m.sent[1])-1].Content
	if !strings.Contains(feedback, "only the standard library") {
		t.Errorf("feedback: %s", feedback)
	}
}

func TestModelNeverPasses(t *testing.T) {
	dir := bench(t, "code-go-wrap-01", "repo")
	orig := read(t, filepath.Join(dir, "keywrap.go"))
	broken := strings.Replace(orig, "rsa.EncryptOAEP", "rsa.EncryptOAEPX", 1) // still RSA, and broken
	for _, a := range []string{
		answer(orig + "\n// migrated\n"), // a comment, still RSA
		answer(broken),
		"No code block, sorry.",
		answer("package keywrap\n") + "\n```go\npackage keywrap\n```\n",                           // two blocks
		answer("package keywrap\n\nfunc Wrap(pub, s []byte) ([]byte, error) { return s, nil }\n"), // no crypto: tests fail
	} {
		r := runOne(t, dir, &scripted{answers: []string{a}})
		if r.Status != NeedPerson || r.After != nil {
			t.Errorf("accepted %.60q: %+v", a, r)
		}
	}
}

func TestRedaction(t *testing.T) {
	src := `package x

import "crypto/rsa"

const awsKey = "AKIAIOSFODNN7EXAMPLE"
var dsn = "postgres://app:s3cr3t-Pa55@db:5432/app"
var password = "hunter2hunter2"
var keyHex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
var pem = ` + "`-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----`" + `
var fromEnv = os.Getenv("API_KEY")
var _ = rsa.GenerateKey
`
	r := NewRedactor()
	out := r.Redact(src)
	for _, secret := range []string{"AKIAIOSFODNN7EXAMPLE", "s3cr3t-Pa55", "hunter2hunter2", "00112233445566778899aabbccddeeff", "MIIEpAIBAAKCAQEA"} {
		if strings.Contains(out, secret) {
			t.Errorf("%s not redacted:\n%s", secret, out)
		}
	}
	if !strings.Contains(out, `os.Getenv("API_KEY")`) || !strings.Contains(out, "rsa.GenerateKey") {
		t.Errorf("code redacted:\n%s", out)
	}
	back, err := r.Restore(out, out)
	if err != nil || back != src {
		t.Fatalf("restore: %v", err)
	}
	if _, err := r.Restore(out, strings.Replace(out, "REWRAP_REDACTED_1", "AKIAOTHERKEY0000000", 1)); err == nil {
		t.Error("a changed placeholder was accepted")
	}
	if _, err := r.Restore(out, out+"\n// REWRAP_REDACTED_99\n"); err == nil {
		t.Error("an invented placeholder was accepted")
	}
}

// Nothing secret in a repository reaches the model, and the model key
// never reaches the repository's tests.
func TestSecretsStayHome(t *testing.T) {
	dir := bench(t, "code-go-wrap-01", "repo")
	p := filepath.Join(dir, "keywrap.go")
	src := read(t, p) + "\nconst deployToken = \"ghp_abcdefghijklmnopqrstuvwxyz0123456789\"\n"
	os.WriteFile(p, []byte(src), 0o644)
	os.WriteFile(filepath.Join(dir, "env_test.go"), []byte("package keywrap\n\nimport (\n\t\"os\"\n\t\"testing\"\n)\n\nfunc TestNoKey(t *testing.T) {\n\tif os.Getenv(\"REWRAP_MODEL_API_KEY\") != \"\" {\n\t\tt.Fatal(\"the model key reached the tests\")\n\t}\n}\n"), 0o644)
	t.Setenv("REWRAP_MODEL_API_KEY", "sk-test-should-not-leak-1234567890")

	sol := read(t, filepath.Join(bench(t, "code-go-wrap-01", "solution"), "keywrap.go")) + "\nconst deployToken = \"REWRAP_REDACTED_1\"\n"
	m := &scripted{answers: []string{answer(sol)}}
	r := runOne(t, dir, m)
	if r.Status != Fixed || r.Redacted < 1 {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(string(r.After), "ghp_abcdefghijklmnopqrstuvwxyz0123456789") {
		t.Error("the secret was not put back")
	}
	for _, msgs := range m.sent {
		for _, msg := range msgs {
			if strings.Contains(msg.Content, "ghp_abcdef") {
				t.Fatal("a secret reached the model")
			}
		}
	}
}

func TestPathSafety(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "nginx.conf")
	os.WriteFile(outside, []byte("ssl_ecdh_curve X25519;\n"), 0o644)
	if err := os.Symlink(outside, filepath.Join(dir, "nginx.conf")); err != nil {
		t.Skip(err)
	}
	// A folder on the way that is a link leaves the repository too.
	os.Symlink(filepath.Dir(outside), filepath.Join(dir, "linked"))
	for _, task := range []Task{{Path: "nginx.conf"}, {Path: "../x/nginx.conf"}, {Path: "/etc/nginx/nginx.conf"}, {Path: "linked/nginx.conf"}} {
		r := Run(context.Background(), dir, []Task{task}, Options{})
		if r[0].Status != Failed {
			t.Errorf("%s: %+v", task.Path, r[0])
		}
	}
}

// A new test file may not be put through a linked folder: that would
// write outside the repository.
func TestNewTestThroughLinkedFolder(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(dir, "keywrap.py"), []byte("x = 1\n"), 0o644)
	if err := os.Symlink(outside, filepath.Join(dir, "ext")); err != nil {
		t.Skip(err)
	}
	os.Mkdir(filepath.Join(dir, "tests"), 0o755)
	for _, p := range []string{"ext/test_x.py", "ext/sub/test_x.py"} {
		if err := newFilesOK(dir, "keywrap.py", map[string][]byte{p: []byte("def test_x(): pass\n")}); err == nil {
			t.Errorf("%s accepted", p)
		}
	}
	if err := newFilesOK(dir, "keywrap.py", map[string][]byte{"tests/test_x.py": []byte("def test_x(): pass\n")}); err != nil {
		t.Errorf("a real folder was refused: %v", err)
	}
	if err := SafeParents(dir, "ext/test_x.py"); err == nil {
		t.Error("SafeParents accepted a linked folder")
	}
}

func TestHTTPModels(t *testing.T) {
	const key = "sk-test-0123456789abcdef"
	var got http.Header
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &body)
		switch r.URL.Path {
		case "/v1/chat/completions":
			io.WriteString(w, `{"choices":[{"message":{"content":"openai answer"}}]}`)
		case "/v1/messages":
			io.WriteString(w, `{"content":[{"type":"text","text":"anthropic answer"}]}`)
		case "/redirect/chat/completions":
			http.Redirect(w, r, "/v1/chat/completions", http.StatusTemporaryRedirect)
		default:
			w.WriteHeader(401)
			io.WriteString(w, `{"error":"bad key `+key+`"}`)
		}
	}))
	defer srv.Close()
	ctx := context.Background()

	m, _ := NewModel(ModelConfig{URL: srv.URL + "/v1", Model: "local", Key: key})
	if a, err := m.Complete(ctx, "sys", []Message{{Role: "user", Content: "hi"}}); err != nil || a != "openai answer" || got.Get("Authorization") != "Bearer "+key {
		t.Fatalf("openai: %q %v %v", a, err, got)
	}
	if msgs := body["messages"].([]any); msgs[0].(map[string]any)["role"] != "system" {
		t.Error("no system message")
	}
	m, _ = NewModel(ModelConfig{API: "anthropic", URL: srv.URL, Model: "hosted", Key: key})
	if a, err := m.Complete(ctx, "sys", []Message{{Role: "user", Content: "hi"}}); err != nil || a != "anthropic answer" || got.Get("x-api-key") != key || body["system"] != "sys" {
		t.Fatalf("anthropic: %q %v", a, err)
	}
	// Redirects are not followed, and an error echoing the key hides it.
	m, _ = NewModel(ModelConfig{URL: srv.URL + "/redirect", Model: "x", Key: key})
	if _, err := m.Complete(ctx, "s", nil); err == nil || strings.Contains(err.Error(), key) {
		t.Errorf("redirect: %v", err)
	}
	m, _ = NewModel(ModelConfig{URL: srv.URL + "/nope", Model: "x", Key: key})
	if _, err := m.Complete(ctx, "s", nil); err == nil || strings.Contains(err.Error(), key) {
		t.Errorf("error leaks the key: %v", err)
	}
	// A key is never sent in the clear to another machine.
	if _, err := NewModel(ModelConfig{URL: "http://models.example.com/v1", Model: "x", Key: key}); err == nil {
		t.Error("a key over http to a remote host was allowed")
	}
	if _, err := NewModel(ModelConfig{URL: "http://localhost:11434/v1", Model: "x", Key: key}); err != nil {
		t.Error(err)
	}
	if _, err := NewModel(ModelConfig{URL: "file:///etc/passwd", Model: "x"}); err == nil {
		t.Error("a file URL was accepted")
	}
	if _, err := NewModel(ModelConfig{}); err != ErrNoModel {
		t.Error(err)
	}
}

func TestUnifiedDiff(t *testing.T) {
	a := "a\nb\nc\nd\ne\nf\ng\nh\ni\nj\n"
	b := "a\nb\nC\nd\ne\nf\ng\nh\ni\nj\nk\n"
	d := UnifiedDiff("f.txt", []byte(a), []byte(b))
	for _, want := range []string{"--- a/f.txt", "+++ b/f.txt", "-c\n+C\n", "+k\n"} {
		if !strings.Contains(d, want) {
			t.Errorf("want %q in\n%s", want, d)
		}
	}
	if UnifiedDiff("f", []byte(a), []byte(a)) != "" || ChangedLines([]byte(a), []byte(b)) != 3 {
		t.Error("equal files or line count")
	}
}

// TR-24: "fixed (by rules)", not "fixed rules".
func TestProgressLine(t *testing.T) {
	if got := progressLine("web/nginx.conf", Result{Status: Fixed, By: "rules"}); got != "web/nginx.conf: fixed (by rules)" {
		t.Fatalf("%q", got)
	}
	if got := progressLine("a.go", Result{Status: Failed}); got != "a.go: failed" {
		t.Fatalf("%q", got)
	}
}
