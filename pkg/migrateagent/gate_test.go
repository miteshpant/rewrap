// SPDX-License-Identifier: FSL-1.1-ALv2

package migrateagent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miteshpant/rewrap/pkg/scan"
)

func status(checks []Check, name string) (string, string) {
	for _, c := range checks {
		if c.Name == name {
			return c.Status, c.Detail
		}
	}
	return "", ""
}

func codeChange(t *testing.T, edit func(sol string) string, tests map[string][]byte) []Check {
	t.Helper()
	dir := bench(t, "code-go-wrap-01", "repo")
	before := []byte(read(t, filepath.Join(dir, "keywrap.go")))
	sol := read(t, filepath.Join(bench(t, "code-go-wrap-01", "solution"), "keywrap.go"))
	task := Task{Path: "keywrap.go", Format: scan.FormatCode}
	return Gate(context.Background(), dir, Change{Task: task, Before: before, After: []byte(edit(sol)), NewFiles: tests}, false)
}

func TestGatePublicAPI(t *testing.T) {
	for _, edit := range []func(string) string{
		func(s string) string { return strings.ReplaceAll(s, "func Wrap(", "func Seal(") }, // renamed
		func(s string) string {
			return strings.Replace(s, "func Wrap(pub, secret []byte)", "func Wrap(pub []byte)", 1)
		}, // signature
	} {
		checks := codeChange(t, edit, nil)
		if st, d := status(checks, "public API"); st != Failure || !strings.Contains(d, "callers would break") {
			t.Errorf("%s %s", st, d)
		}
	}
}

// Every changed function must run in a test: new code with no test is
// refused until a new test file calls it.
func TestGateCoverage(t *testing.T) {
	extra := func(s string) string {
		return s + "\n// Rotate re-seals a secret to a new key.\nfunc Rotate(r *Recipient, blob []byte, to []byte) ([]byte, error) {\n\ts, err := r.Unwrap(blob)\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\treturn Wrap(to, s)\n}\n"
	}
	if st, d := status(codeChange(t, extra, nil), "coverage"); st != Failure || !strings.Contains(d, "Rotate") {
		t.Fatalf("untested function: %s %s", st, d)
	}
	test := []byte("package keywrap\n\nimport (\n\t\"bytes\"\n\t\"testing\"\n)\n\nfunc TestRotate(t *testing.T) {\n\ta, _ := NewRecipient()\n\tb, _ := NewRecipient()\n\ts, _ := Wrap(a.PublicKey(), []byte(\"k\"))\n\tr, err := Rotate(a, s, b.PublicKey())\n\tif err != nil {\n\t\tt.Fatal(err)\n\t}\n\tif got, _ := b.Unwrap(r); !bytes.Equal(got, []byte(\"k\")) {\n\t\tt.Fatal(\"rotate\")\n\t}\n}\n")
	checks := codeChange(t, extra, map[string][]byte{"keywrap_rotate_test.go": test})
	if f := failures(checks); len(f) != 0 {
		t.Fatalf("with a test: %v", f)
	}
	// A new test may not hide a failure: a failing new test fails the gate.
	bad := []byte("package keywrap\n\nimport \"testing\"\n\nfunc TestRotate(t *testing.T) { t.Fatal(\"no\") }\n")
	if st, _ := status(codeChange(t, extra, map[string][]byte{"keywrap_rotate_test.go": bad}), "tests"); st != Failure {
		t.Error("a failing new test passed")
	}
}

func TestGateNewFiles(t *testing.T) {
	ok := []byte("package keywrap\n")
	for name, files := range map[string]map[string][]byte{
		"not a test":        {"helper.go": ok},
		"an existing test":  {"keywrap_test.go": ok},
		"another directory": {"sub/x_test.go": ok},
		"outside":           {"../x_test.go": ok},
		"RSA in a new test": {"rsa_test.go": []byte("package keywrap\n\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n\t\"testing\"\n)\n\nfunc TestR(t *testing.T) { rsa.GenerateKey(rand.Reader, 2048) }\n")},
		"third party":       {"x_test.go": []byte("package keywrap\n\nimport _ \"golang.org/x/crypto/sha3\"\n")},
	} {
		if f := failures(codeChange(t, func(s string) string { return s }, files)); len(f) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestGateConfigCompatibility(t *testing.T) {
	before := []byte("server {\n  ssl_ecdh_curve X25519:prime256v1;\n}\n")
	task := Task{Path: "nginx.conf", Format: scan.FormatTLSConfig}
	for name, after := range map[string]string{
		"no fallback":     "server {\n  ssl_ecdh_curve X25519MLKEM768;\n}\n",
		"deleted":         "server {\n}\n",
		"hybrid last":     "server {\n  ssl_ecdh_curve X25519:X25519MLKEM768;\n}\n",
		"hybrid in a doc": "server {\n  # ssl_ecdh_curve X25519MLKEM768:X25519;\n}\n",
	} {
		checks := Gate(context.Background(), t.TempDir(), Change{Task: task, Before: before, After: []byte(after)}, true)
		if len(failures(checks)) == 0 {
			t.Errorf("%s: accepted %+v", name, checks)
		}
	}
	good := Gate(context.Background(), t.TempDir(), Change{Task: task, Before: before, After: []byte("server {\n  ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;\n}\n")}, true)
	if f := failures(good); len(f) != 0 {
		t.Fatal(f)
	}
	// No validator installed: reported as skipped, never as passed.
	t.Setenv("PATH", t.TempDir())
	good = Gate(context.Background(), t.TempDir(), Change{Task: task, Before: before, After: []byte("server {\n  ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;\n}\n")}, true)
	if st, d := status(good, "validator"); st != Skipped || !strings.Contains(d, "not installed") {
		t.Errorf("%s %s", st, d)
	}
}

// The platform's own validator judges the change against the original.
func TestGateValidator(t *testing.T) {
	bin := t.TempDir()
	// A stand-in nginx: rejects files that say BROKEN.
	script := "#!/bin/sh\nfor a; do f=$a; done\nif grep -q BROKEN \"$f\"; then echo \"nginx: [emerg] bad\"; exit 1; fi\nexit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "nginx"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	task := Task{Path: "nginx.conf", Format: scan.FormatTLSConfig}
	gate := func(before, after string) (string, string) {
		return status(Gate(context.Background(), t.TempDir(), Change{Task: task, Before: []byte(before), After: []byte(after)}, true), "validator")
	}
	if st, _ := gate("ssl_ecdh_curve X25519;\n", "ssl_ecdh_curve X25519MLKEM768:X25519;\n"); st != Passed {
		t.Errorf("valid change: %s", st)
	}
	if st, d := gate("ssl_ecdh_curve X25519;\n", "ssl_ecdh_curve X25519MLKEM768:X25519; BROKEN\n"); st != Failure || !strings.Contains(d, "rejects the change") {
		t.Errorf("broken change: %s %s", st, d)
	}
	if st, _ := gate("ssl_ecdh_curve X25519; BROKEN\n", "ssl_ecdh_curve X25519MLKEM768:X25519; BROKEN\n"); st != Skipped {
		t.Errorf("an original that fails alone: %s", st)
	}
}

func TestGateRequirementKept(t *testing.T) {
	for _, c := range []struct{ path, before, after string }{
		{"package.json", "{\"engines\": {\"node\": \"^20 || ^22\"}}", "{\"engines\": {\"yarn\": \"^1\"}}"},
		{"requirements.txt", "requests\ncryptography>=42,<47\n", "requests\n"},
		{"go.mod", "module x\n\ngo 1.21\n", "module x\n"},
		{"pom.xml", "<project><dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>1.78</version></dependency></dependencies></project>", "<project><dependencies></dependencies></project>"},
	} {
		checks := Gate(context.Background(), t.TempDir(), Change{Task: Task{Path: c.path, Format: scan.FormatManifest}, Before: []byte(c.before), After: []byte(c.after)}, true)
		if st, _ := status(checks, "requirement kept"); st != Failure {
			t.Errorf("%s: deleting the requirement passed: %v", c.path, checks)
		}
	}
}

func TestGateGoCurves(t *testing.T) {
	before := []byte("package main\n\nimport \"crypto/tls\"\n\nvar C = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}\n")
	task := Task{Path: "main.go", Format: scan.FormatCode}
	only := []byte("package main\n\nimport \"crypto/tls\"\n\nvar C = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}\n")
	if st, _ := status(Gate(context.Background(), t.TempDir(), Change{Task: task, Before: before, After: only}, true), "compatibility"); st != Failure {
		t.Errorf("hybrid only: %s", st)
	}
}

func TestParseAnswerBlocks(t *testing.T) {
	a := "Why.\n\n```go\npackage x\n```\n\nAnd a test:\n\n```go\n// file: x_pq_test.go\npackage x\n```\n"
	expl, code, tests, err := parseAnswer("pkg/x.go", a)
	if err != nil || code != "package x\n" || len(tests) != 1 || tests["pkg/x_pq_test.go"] == "" || !strings.Contains(expl, "And a test") {
		t.Fatalf("%q %q %v %v", expl, code, tests, err)
	}
	if _, _, _, err := parseAnswer("x.go", "```go\npackage x\n```\n```go\npackage y\n```\n"); err == nil {
		t.Error("an unnamed second block was accepted")
	}
	if _, _, _, err := parseAnswer("x.go", "```go\n// file: ../../etc/x_test.go\npackage y\n```\n```go\n// file: ../evil_test.go\n```\n"); err == nil {
		t.Error("a path in the file name was accepted")
	}
}
