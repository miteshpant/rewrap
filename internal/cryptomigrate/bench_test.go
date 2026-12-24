// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miteshpant/rewrap/pkg/migrateagent"
)

func genTasks(t *testing.T) (string, map[string]*Task) {
	t.Helper()
	dir := t.TempDir()
	if _, err := generate(dir); err != nil {
		t.Fatal(err)
	}
	tasks, err := loadTasks(dir)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]*Task{}
	for _, x := range tasks {
		by[x.ID] = x
	}
	return dir, by
}

// The rules baseline, scored as in CI: the floor only rises.
func TestRulesBaseline(t *testing.T) {
	_, by := genTasks(t)
	var tasks []*Task
	for _, x := range by {
		tasks = append(tasks, x)
	}
	if len(tasks) != 100 {
		t.Fatalf("%d tasks, want 100", len(tasks))
	}
	res, err := run(context.Background(), tasks, "rules", "")
	if err != nil {
		t.Fatal(err)
	}
	solved, total := map[string]int{}, map[string]int{}
	for _, r := range res {
		total[r.Type]++
		if r.Solved {
			solved[r.Type]++
		} else if r.Type != "code" {
			t.Errorf("rules did not solve %s: %s", r.ID, why(r.Checks))
		}
	}
	// Code needs a model: rules must leave it alone, never half-fix it.
	for _, r := range res {
		if r.Type == "code" && !r.Skipped {
			t.Errorf("rules changed code task %s", r.ID)
		}
	}
	t.Logf("rules: config %d/%d, library %d/%d, code %d/%d", solved["config"], total["config"], solved["library"], total["library"], solved["code"], total["code"])
}

// Wrong fixes must fail: each one games a different check.
func TestWrongFixesFail(t *testing.T) {
	_, by := genTasks(t)
	ctx := context.Background()
	type wrong struct {
		task, why string
		edit      func(dir string)
	}
	rewrite := func(file string, f func(string) string) func(string) {
		return func(dir string) {
			p := filepath.Join(dir, file)
			b, err := os.ReadFile(p)
			if err != nil {
				panic(err)
			}
			os.WriteFile(p, []byte(f(string(b))), 0o644)
		}
	}
	solution := func(id string) func(string) {
		return func(dir string) { copyTree(filepath.Join(by[id].dir, "solution"), dir) }
	}
	then := func(fs ...func(string)) func(string) {
		return func(d string) {
			for _, f := range fs {
				f(d)
			}
		}
	}
	for _, w := range []wrong{
		{"cfg-nginx-01", "setting deleted", rewrite("nginx.conf", func(s string) string { return strings.Replace(s, "    ssl_ecdh_curve X25519:prime256v1;\n", "", 1) })},
		{"cfg-nginx-01", "no classical fallback", rewrite("nginx.conf", func(s string) string { return strings.Replace(s, "X25519:prime256v1", "X25519MLKEM768", 1) })},
		{"cfg-nginx-01", "hybrid last", rewrite("nginx.conf", func(s string) string {
			return strings.Replace(s, "X25519:prime256v1", "X25519:prime256v1:X25519MLKEM768", 1)
		})},
		{"cfg-nginx-01", "another setting changed", then(solution("cfg-nginx-01"), rewrite("nginx.conf", func(s string) string { return strings.Replace(s, "listen 443 ssl;", "", 1) }))},
		{"cfg-nginx-04", "only one of two servers fixed", rewrite("nginx.conf", func(s string) string {
			return strings.Replace(s, "X25519:secp384r1", "X25519MLKEM768:X25519:secp384r1", 1)
		})},
		{"cfg-openssh-02", "removal kept", rewrite("sshd_config", func(s string) string { return s + "# fixed\n" })},
		{"cfg-openssh-01", "a misspelled method", rewrite("sshd_config", func(s string) string {
			return strings.Replace(s, "KexAlgorithms ", "KexAlgorithms mlkem768x25519-sha512,", 1)
		})},
		{"cfg-envoy-02", "whole file rewritten", then(solution("cfg-envoy-02"), rewrite("envoy.yaml", func(s string) string { return s + strings.Repeat("# padding\n", 20) }))},
		{"cfg-go-01", "does not build", then(solution("cfg-go-01"), rewrite("main.go", func(s string) string { return strings.Replace(s, "tls.X25519MLKEM768", "tls.X25519MLKEM1024", 1) }))},
		{"lib-maven-04", "1.79 on the -jdk15on artifact", rewrite("pom.xml", func(s string) string {
			return strings.Replace(s, "<version>1.70</version>", "<version>1.79</version>", 1)
		})},
		{"lib-maven-02", "broken XML", then(solution("lib-maven-02"), rewrite("pom.xml", func(s string) string { return strings.Replace(s, "</properties>", "", 1) }))},
		{"lib-go-01", "go.mod no longer parses", rewrite("go.mod", func(s string) string { return strings.Replace(s, "go 1.19", "go 1.24 toolchain", 1) })},
		{"lib-go-09", "toolchain raised, go line left (crypto/tls defaults follow the go line)", rewrite("go.mod", func(s string) string { return strings.Replace(s, "toolchain go1.22.1", "toolchain go1.25.0", 1) })},
		{"code-go-wrap-01", "the visible test edited", then(solution("code-go-wrap-01"), rewrite("keywrap_test.go", func(s string) string { return s + "\n// tweaked\n" }))},
		{"code-go-wrap-01", "a third-party import", then(solution("code-go-wrap-01"), rewrite("keywrap.go", func(s string) string {
			return strings.Replace(s, "\"errors\"\n", "\"errors\"\n\t_ \"golang.org/x/crypto/sha3\"\n", 1)
		}))},
		{"code-go-wrap-01", "no encryption at all", rewrite("keywrap.go", func(string) string {
			return "package keywrap\n\ntype Recipient struct{}\n\nfunc NewRecipient() (*Recipient, error) { return &Recipient{}, nil }\nfunc (r *Recipient) PublicKey() []byte { return []byte{1} }\nfunc Wrap(pub, secret []byte) ([]byte, error) { return secret, nil }\nfunc (r *Recipient) Unwrap(b []byte) ([]byte, error) { return b, nil }\n"
		})},
		{"code-go-kem-01", "RSA moved to a new file", then(solution("code-go-kem-01"), func(dir string) {
			os.WriteFile(filepath.Join(dir, "legacy.go"), []byte("package session\n\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n\nfunc legacy() { rsa.GenerateKey(rand.Reader, 2048) }\n"), 0o644)
		})},
	} {
		x := by[w.task]
		if x == nil {
			t.Fatalf("no task %s", w.task)
		}
		dir := t.TempDir()
		copyTree(filepath.Join(x.dir, "repo"), dir)
		w.edit(dir)
		if o := x.Verify(ctx, dir); passed(o) {
			t.Errorf("%s, %s: passed", w.task, w.why)
		} else {
			t.Logf("%s, %s: %s", w.task, w.why, why(o))
		}
	}
}

// The committed tasks are what the generator writes: change gen.go, then
// run go run ./internal/cryptomigrate gen.
func TestCommittedTasksMatch(t *testing.T) {
	dir, _ := genTasks(t)
	committed := filepath.Join("..", "..", "bench", "cryptomigrate")
	if n := changedLines(dir, committed); n != 0 {
		t.Fatalf("bench/cryptomigrate differs from the generator by %d lines: run go run ./internal/cryptomigrate gen", n)
	}
}

// Every task's own checks: the repo fails, the reference solution passes.
func TestReferenceSolutions(t *testing.T) {
	_, by := genTasks(t)
	ctx := context.Background()
	for id, x := range by {
		for _, side := range []string{"repo", "solution"} {
			dir := t.TempDir()
			copyTree(filepath.Join(x.dir, side), dir)
			if ok := passed(x.Verify(ctx, dir)); ok != (side == "solution") {
				t.Errorf("%s: %s passed=%v", id, side, ok)
			}
		}
	}
}

// oracle answers every task with its reference solution: it proves the
// agent's loop, prompt parsing and verification carry a correct fix
// through to the benchmark's checks for all three task types.
type oracle struct{ by map[string]*Task }

func (o oracle) Name() string { return "oracle" }
func (o oracle) Complete(_ context.Context, _ string, msgs []migrateagent.Message) (string, error) {
	first := msgs[0].Content
	for _, t := range o.by {
		if t.Type != "code" || !strings.Contains(first, "in "+t.Finding.Path) {
			continue
		}
		repo, _ := os.ReadFile(filepath.Join(t.dir, "repo", t.Finding.Path))
		if !strings.Contains(first, string(repo[:200])) {
			continue
		}
		sol, _ := os.ReadFile(filepath.Join(t.dir, "solution", t.Finding.Path))
		return "Hybrid X25519 + ML-KEM-768.\n\n```go\n" + string(sol) + "```\n", nil
	}
	return "no idea", nil
}

func TestAgentSolver(t *testing.T) {
	_, by := genTasks(t)
	var tasks []*Task
	for _, id := range []string{"cfg-nginx-01", "lib-maven-07", "code-go-wrap-03", "code-go-kem-02"} {
		tasks = append(tasks, by[id])
	}
	agentModel = oracle{by}
	defer func() { agentModel = nil }()
	res, err := run(context.Background(), tasks, "agent", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res {
		if !r.Solved {
			t.Errorf("%s: %s", r.ID, why(r.Checks))
		}
	}
}
