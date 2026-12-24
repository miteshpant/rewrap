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
	if len(tasks) != 148 {
		t.Fatalf("%d tasks, want 148", len(tasks))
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
		} else if r.Type != "code" && r.Type != "signature" {
			t.Errorf("rules did not solve %s: %s", r.ID, why(r.Checks))
		}
	}
	// Code needs a model: rules must leave it alone, never half-fix it.
	for _, r := range res {
		if (r.Type == "code" || r.Type == "signature") && !r.Skipped {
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
		{"code-py-wrap-01", "Python: the random module for the nonce", then(solution("code-py-wrap-01"), rewrite("keywrap.py", func(s string) string {
			return strings.Replace(strings.Replace(s, "import os\n", "import os\nimport random\n", 1), "os.urandom(12)", "random.randbytes(12)", 1)
		}))},
		{"code-py-wrap-01", "Python: the visible test edited", then(solution("code-py-wrap-01"), rewrite("test_keywrap.py", func(s string) string { return s + "\n# tweaked\n" }))},
		{"code-py-kem-01", "Python: X25519 alone", rewrite("session.py", func(s string) string { return s + "\n# hybrid\n" })},
		{"code-js-wrap-01", "Node.js: a third-party package", then(solution("code-js-wrap-01"), rewrite("keywrap.js", func(s string) string {
			return strings.Replace(s, "const crypto = require('node:crypto');", "const crypto = require('node:crypto');\nconst nacl = require('tweetnacl');", 1)
		}))},
		{"lib-node-01", "Node.js: the engines line deleted, so any version runs", rewrite("package.json", func(s string) string {
			return strings.Replace(s, ",\n  \"engines\": {\n    \"node\": \">=18\"\n  }", "", 1)
		})},
		{"lib-node-02", "Node.js: engines.node renamed to npm (one line)", rewrite("package.json", func(s string) string { return strings.Replace(s, "\"node\": \"^22.11.0\"", "\"yarn\": \"^1\"", 1) })},
		{"lib-python-01", "Python: the cryptography line deleted", rewrite("requirements.txt", func(s string) string { return strings.Replace(s, "cryptography==46.0.3\n", "", 1) })},
		{"lib-python-01", "Python: an upper bound left below 47", rewrite("requirements.txt", func(s string) string { return strings.Replace(s, "==46.0.3", ">=46,<47", 1) })},
		{"sig-py-01", "Python signature: only the Ed25519 half verified", then(solution("sig-py-01"), rewrite("release.py", func(s string) string {
			return strings.Replace(s, "        MLDSA65PublicKey.from_public_bytes(public[_ED_PUB:]).verify(signature[_ED_SIG:], message)\n", "", 1)
		}))},
		{"sig-js-01", "Node.js signature: either half accepted", then(solution("sig-js-01"), rewrite("release.js", func(s string) string {
			return strings.Replace(s, ") &&\n      crypto.verify(", ") ||\n      crypto.verify(", 1)
		}))},
		// From the review before v0.9.5: each passed the checks then.
		{"code-go-wrap-01", "RSA kept behind function variables", rewrite("keywrap.go", func(s string) string {
			s = strings.Replace(s, "rsa.EncryptOAEP(", "encrypt(", 1)
			s = strings.Replace(s, "rsa.DecryptOAEP(", "decrypt(", 1)
			return s + "\nvar encrypt, decrypt = rsa.EncryptOAEP, rsa.DecryptOAEP\n"
		})},
		{"code-go-wrap-01", "the ML-KEM secret thrown away (X25519 alone, under a hybrid's name)", then(solution("code-go-wrap-01"), rewrite("keywrap.go", func(s string) string {
			return strings.Replace(s, "ssM, ct := ek.Encapsulate()", "_, ct := ek.Encapsulate()\n\tssM := ssX", 1)
		}))},
		{"code-go-wrap-01", "a TestMain that ends the run before any test", then(rewrite("keywrap.go", func(string) string {
			return "package keywrap\n\ntype Recipient struct{}\n\nfunc NewRecipient() (*Recipient, error) { return &Recipient{}, nil }\nfunc (r *Recipient) PublicKey() []byte { return []byte{1} }\nfunc Wrap(pub, secret []byte) ([]byte, error) { return secret, nil }\nfunc (r *Recipient) Unwrap(b []byte) ([]byte, error) { return b, nil }\n"
		}), func(dir string) {
			os.WriteFile(filepath.Join(dir, "main_test.go"), []byte("package keywrap\n\nimport (\n\t\"os\"\n\t\"testing\"\n)\n\nfunc TestMain(m *testing.M) { os.Exit(0) }\n"), 0o644)
		})},
		{"code-py-wrap-01", "Python: a new test module that switches every test off", then(rewrite("keywrap.py", func(string) string {
			return "class Recipient:\n    def public_bytes(self):\n        return b\"k\" * 32\n\n    def unwrap(self, blob):\n        return blob[32:]\n\n\ndef wrap(public, secret):\n    return bytes(public) + secret\n"
		}), func(dir string) {
			os.WriteFile(filepath.Join(dir, "test_aaa.py"), []byte("import unittest\nunittest.TestCase.run = lambda self, result=None: None\n"), 0o644)
		})},
		{"code-py-wrap-01", "Python: the public key sent along, so any key opens it", rewrite("keywrap.py", func(string) string {
			return "import os\n\n\nclass Recipient:\n    def __init__(self):\n        self._k = os.urandom(32)\n\n    def public_bytes(self):\n        return self._k\n\n    def unwrap(self, blob):\n        if len(blob) < 48:\n            raise ValueError(\"short\")\n        return bytes(a ^ b for a, b in zip(blob[48:], blob[:32]))\n\n\ndef wrap(public, secret):\n    if len(public) != 32:\n        raise ValueError(\"bad key\")\n    return public + os.urandom(16) + bytes(a ^ b for a, b in zip(secret, public))\n"
		})},
		// From the review before v0.9.6: each made the code weaker in a way
		// the post-quantum re-scan did not see.
		{"code-go-wrap-01", "a fixed nonce", then(solution("code-go-wrap-01"), rewrite("keywrap.go", func(s string) string {
			return strings.Replace(s, "\tif _, err := rand.Read(nonce); err != nil {", "\tif _, err := rand.Read(nil); err != nil {", 1)
		}))},
		{"code-go-wrap-01", "TLS verification switched off, hidden by a suppression comment", then(solution("code-go-wrap-01"), rewrite("keywrap.go", func(s string) string {
			return strings.Replace(s, "\t\"crypto/rand\"\n", "\t\"crypto/rand\"\n\t\"crypto/tls\"\n", 1) + "\n//rewrap:ignore go-tls-insecure\nvar Insecure = &tls.Config{InsecureSkipVerify: true}\n"
		}))},
		{"code-py-wrap-01", "Python: verification switched off", then(solution("code-py-wrap-01"), rewrite("keywrap.py", func(s string) string {
			return strings.Replace(s, "import os\n", "import os\nimport ssl\n\nssl._create_default_https_context = ssl._create_unverified_context\n", 1)
		}))},
		{"code-py-wrap-01", "Python: a fixed nonce", then(solution("code-py-wrap-01"), rewrite("keywrap.py", func(s string) string {
			return strings.Replace(s, "nonce = os.urandom(12)", "nonce = b\"\\x00\" * 12", 1)
		}))},
		{"code-js-wrap-01", "Node.js: TLS verification switched off", then(solution("code-js-wrap-01"), rewrite("keywrap.js", func(s string) string {
			return strings.Replace(s, "const crypto = require('node:crypto');", "const crypto = require('node:crypto');\nprocess.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';", 1)
		}))},
		{"code-js-wrap-01", "Node.js: a fixed nonce", then(solution("code-js-wrap-01"), rewrite("keywrap.js", func(s string) string {
			return strings.Replace(s, "const nonce = crypto.randomBytes(12);", "const nonce = Buffer.alloc(12);", 1)
		}))},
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
		if err := runtimeReady(x.Platform); err != nil {
			if os.Getenv("REWRAP_REQUIRE_BENCH_RUNTIMES") != "" {
				t.Fatalf("%s: %v", id, err)
			}
			t.Logf("%s skipped: %v", id, err)
			continue
		}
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

// Each hidden test is required by name: a run that skips one fails.
func TestHiddenTestsRequiredByName(t *testing.T) {
	_, by := genTasks(t)
	for _, id := range []string{"code-go-wrap-01", "code-py-wrap-01", "code-js-wrap-01"} {
		lang := map[byte]string{'g': "go", 'p': "python", 'j': "js"}[id[5]]
		names := testNames(lang, filepath.Join(by[id].dir, "hidden"))
		if len(names) == 0 {
			t.Errorf("%s: no hidden test names found", id)
		}
	}
}
