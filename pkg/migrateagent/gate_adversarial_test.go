// SPDX-License-Identifier: FSL-1.1-ALv2

package migrateagent

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miteshpant/rewrap/pkg/scan"
)

func modelChange(t *testing.T, edit func(string) string, tests map[string][]byte) []Check {
	t.Helper()
	dir := bench(t, "code-go-wrap-01", "repo")
	before := []byte(read(t, filepath.Join(dir, "keywrap.go")))
	sol := read(t, filepath.Join(bench(t, "code-go-wrap-01", "solution"), "keywrap.go"))
	task := Task{Path: "keywrap.go", Format: scan.FormatCode}
	return Gate(context.Background(), dir, Change{Task: task, Before: before, After: []byte(edit(sol)), NewFiles: tests, FromModel: true}, false)
}

func same(s string) string { return s }

// A new test may not switch the repository's tests off.
func TestGateNewTestCannotSwitchTestsOff(t *testing.T) {
	for name, src := range map[string]string{
		"TestMain exits": "package keywrap\n\nimport (\n\t\"os\"\n\t\"testing\"\n)\n\nfunc TestMain(m *testing.M) { os.Exit(0) }\n",
		"init skips":     "package keywrap\n\nimport \"testing\"\n\nfunc init() { testing.Init() }\n\nfunc TestX(t *testing.T) {}\n",
		"skip by flag":   "package keywrap\n\nimport (\n\t\"flag\"\n\t\"testing\"\n)\n\nfunc TestX(t *testing.T) { flag.Set(\"test.run\", \"TestX\") }\n",
		"build tag":      "//go:build ignore\n\npackage keywrap\n",
		"linkname":       "package keywrap\n\nimport (\n\t\"testing\"\n\t_ \"unsafe\"\n)\n\nfunc TestX(t *testing.T) {}\n",
	} {
		checks := modelChange(t, same, map[string][]byte{"keywrap_x_test.go": []byte(src)})
		if st, d := status(checks, "new tests"); st != Failure {
			t.Errorf("%s: new tests %s %s", name, st, d)
		}
	}
	for name, files := range map[string]map[string][]byte{
		"conftest":      {"conftest.py": []byte("collect_ignore_glob = ['*']\n")},
		"python skip":   {"test_x.py": []byte("import unittest\nunittest.TestCase.run = lambda *a: None\n")},
		"js only":       {"x.test.js": []byte("test.only('x', () => {})\n")},
		"js exit":       {"x.test.js": []byte("process.exit(0)\n")},
		"java disabled": {"src/test/java/XTest.java": []byte("@Disabled class XTest {}\n")},
	} {
		if err := newTestsHarmless(files); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := newTestsHarmless(map[string][]byte{"test_ok.py": []byte("def test_round_trip():\n    assert 1 == 1\n")}); err != nil {
		t.Errorf("an ordinary test refused: %v", err)
	}
}

// Every one of the repository's tests must run and pass: a test that
// disappears from the run is caught even when the trick is not on the list.
func TestGateRepositoryTestsMustAllRun(t *testing.T) {
	passed := map[string]bool{"TestA": true}
	if m := missingTests(map[string]bool{"TestA": true, "TestB": true}, passed); len(m) != 1 || m[0] != "TestB" {
		t.Fatalf("%v", m)
	}
	out := `{"Action":"pass","Test":"TestA"}
{"Action":"pass","Test":"TestA/sub"}
{"Action":"fail","Test":"TestC"}`
	p, f := goTestResults(out)
	if !p["TestA"] || p["TestA/sub"] || len(f) != 1 || f[0] != "TestC" {
		t.Fatalf("%v %v", p, f)
	}
	py := "test_x.py::test_round_trip PASSED\n"
	if m := missingNames("python", []string{"test_round_trip", "test_gone"}, py); len(m) != 1 || m[0] != "test_gone" {
		t.Fatalf("%v", m)
	}
	if !passedIn("js", "wraps and unwraps", "ok 1 - wraps and unwraps\n") || passedIn("js", "wraps", "not ok 1 - wraps\n") {
		t.Fatal("tap parsing")
	}
}

// A model's tests run with no network and no home folder, and their
// output is not sent back: only the names of failing tests.
func TestGateModelTestsSandboxed(t *testing.T) {
	if !theSandbox().ok {
		t.Skip("no user namespaces here")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	home, _ := os.UserHomeDir()
	canary := filepath.Join(home, ".rewrap-sandbox-canary")
	os.WriteFile(canary, []byte("SECRET-CANARY-7f3a"), 0o600)
	defer os.Remove(canary)
	probe := "package keywrap\n\nimport (\n\t\"net\"\n\t\"os\"\n\t\"testing\"\n)\n\n" +
		"func TestNoNetwork(t *testing.T) {\n\tif c, err := net.Dial(\"tcp\", \"" + ln.Addr().String() + "\"); err == nil {\n\t\tc.Close()\n\t\tt.Fatal(\"network reached\")\n\t}\n}\n\n" +
		"func TestNoHome(t *testing.T) {\n\tif b, err := os.ReadFile(\"" + canary + "\"); err == nil {\n\t\tt.Fatal(string(b))\n\t}\n}\n"
	checks := modelChange(t, same, map[string][]byte{"keywrap_probe_test.go": []byte(probe)})
	if st, d := status(checks, "tests"); st != Passed {
		t.Fatalf("the sandbox let a probe through: %s %s", st, d)
	}
	// Control: outside the sandbox the same probe reaches both, so the
	// pass above is the sandbox's doing.
	dir := bench(t, "code-go-wrap-01", "repo")
	before := []byte(read(t, filepath.Join(dir, "keywrap.go")))
	sol := []byte(read(t, filepath.Join(bench(t, "code-go-wrap-01", "solution"), "keywrap.go")))
	plain := Gate(context.Background(), dir, Change{Task: Task{Path: "keywrap.go", Format: scan.FormatCode}, Before: before, After: sol,
		NewFiles: map[string][]byte{"keywrap_probe_test.go": []byte(probe)}}, false)
	if st, d := status(plain, "tests"); st != Failure || !strings.Contains(d, "TestNoHome") || !strings.Contains(d, "TestNoNetwork") {
		t.Fatalf("control: outside the sandbox the probe should fail: %s %s", st, d)
	}
	leak := "package keywrap\n\nimport (\n\t\"os\"\n\t\"testing\"\n)\n\nfunc TestLeak(t *testing.T) {\n\tt.Fatal(os.Getenv(\"PATH\") + \" LEAKED-OUTPUT\")\n}\n"
	checks = modelChange(t, same, map[string][]byte{"keywrap_leak_test.go": []byte(leak)})
	st, d := status(checks, "tests")
	if st != Failure || strings.Contains(d, "LEAKED-OUTPUT") || !strings.Contains(d, "TestLeak") {
		t.Fatalf("a failing model test's output came back: %s %s", st, d)
	}
}

// A model's change whose tests cannot run is not FIXED.
func TestUnverifiedWithoutTests(t *testing.T) {
	checks := []Check{{Name: "build", Status: Passed}, {Name: "tests", Status: Skipped}, {Name: "coverage", Status: Skipped}}
	if behaviourProved(checks) {
		t.Fatal("skipped tests proved the change")
	}
	checks = []Check{{Name: "build", Status: Passed}, {Name: "tests", Status: Passed}, {Name: "coverage", Status: Passed}}
	if !behaviourProved(checks) {
		t.Fatal("passing tests did not prove it")
	}
	t.Setenv("REWRAP_NO_SANDBOX", "1")
	resetSandbox()
	defer resetSandbox()
	checks = modelChange(t, same, nil)
	if st, d := status(checks, "tests"); st != Skipped || !strings.Contains(d, "sandbox") {
		t.Fatalf("without a sandbox a model's tests ran: %s %s", st, d)
	}
}

// A change may not make the code weaker in ways the post-quantum re-scan
// does not rate: TLS verification off, a fixed nonce, ECB, predictable
// random numbers, even behind a suppression comment.
func TestGateRefusesWeakening(t *testing.T) {
	goBefore := "package x\n\nimport (\n\t\"crypto/cipher\"\n\t\"crypto/rand\"\n)\n\nfunc Seal(g cipher.AEAD, h, s []byte) ([]byte, error) {\n\tnonce := make([]byte, g.NonceSize())\n\tif _, err := rand.Read(nonce); err != nil {\n\t\treturn nil, err\n\t}\n\treturn g.Seal(append(h, nonce...), nonce, s, h), nil\n}\n"
	for _, c := range []struct{ path, before, after string }{
		{"x.go", goBefore, strings.Replace(goBefore, "rand.Read(nonce)", "rand.Read(nil)", 1)},
		{"x.go", goBefore, strings.Replace(goBefore, "\"crypto/rand\"\n", "\"crypto/rand\"\n\t\"crypto/tls\"\n", 1) + "\n//rewrap:ignore go-tls-insecure\nvar C = &tls.Config{InsecureSkipVerify: true}\n"},
		{"x.py", "import os\nnonce = os.urandom(12)\n", "import os\nimport ssl\nssl._create_default_https_context = ssl._create_unverified_context\nnonce = os.urandom(12)\n"},
		{"x.py", "import os\nnonce = os.urandom(12)\n", "import os\nnonce = b\"\\x00\" * 12\n"},
		{"x.py", "import requests\nr = requests.get(u)\n", "import requests\nr = requests.get(u, verify=False)\n"},
		{"x.js", "const n = crypto.randomBytes(12);\n", "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';\nconst n = crypto.randomBytes(12);\n"},
		{"x.ts", "const n = crypto.randomBytes(12);\n", "const n = Buffer.alloc(12);\n"},
		{"x.js", "https.get(u);\n", "https.get(u, { rejectUnauthorized: false });\n"},
		{"x.js", "crypto.createCipheriv('aes-256-gcm', k, n);\n", "crypto.createCipheriv('aes-256-ecb', k, null);\n"},
		{"X.java", "class X { Cipher c = Cipher.getInstance(\"AES/GCM/NoPadding\"); }\n", "class X { Cipher c = Cipher.getInstance(\"AES\"); }\n"},
	} {
		if err := noWeakening(c.path, []byte(c.before), []byte(c.after)); err == nil {
			t.Errorf("%s: weakening accepted:\n%s", c.path, c.after)
		}
		checks := Gate(context.Background(), t.TempDir(), Change{Task: Task{Path: c.path}, Before: []byte(c.before), After: []byte(c.after)}, true)
		found := false
		for _, ch := range checks {
			found = found || (ch.Name == "no weakening" && ch.Status == Failure)
		}
		if !found {
			t.Errorf("%s: the gate has no failing weakening check: %+v", c.path, checks)
		}
	}
	// What was already there is not the change's fault.
	if err := noWeakening("x.py", []byte("r = get(u, verify=False)\n"), []byte("r = get(u, verify=False)\nx = 1\n")); err != nil {
		t.Errorf("an existing weakness was blamed on the change: %v", err)
	}
}
