// SPDX-License-Identifier: FSL-1.1-ALv2

package migrateagent

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func copyFixture(t *testing.T, name string) string {
	t.Helper()
	dir := t.TempDir()
	if err := copyModule(filepath.Join("testdata", name), dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

func needPythonML(t *testing.T) {
	t.Helper()
	if exec.Command("python3", "-I", "-c", "from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey").Run() != nil {
		if os.Getenv("REWRAP_REQUIRE_PYTHON_MLKEM") != "" {
			t.Fatal("REWRAP_REQUIRE_PYTHON_MLKEM is set but python3 with cryptography 47 or later is not installed")
		}
		t.Skip("python3 with cryptography 47 or later is not installed")
	}
}

// The agent fixes Python with a model, through the whole gate.
func TestPythonFix(t *testing.T) {
	needPythonML(t)
	dir := copyFixture(t, "pywrap")
	sol := read(t, filepath.Join(dir, "solution.py.txt"))
	os.Remove(filepath.Join(dir, "solution.py.txt"))
	m := &scripted{answers: []string{"Hybrid X25519 + ML-KEM-768.\n\n```python\n" + sol + "```\n"}}
	r := runOne(t, dir, m)
	if r.Status != Fixed {
		t.Fatalf("%+v", r)
	}
	for _, n := range []string{"re-scan", "imports", "public API", "syntax", "tests"} {
		if st, d := status(r.Checks, n); st != Passed {
			t.Errorf("%s: %s %s", n, st, d)
		}
	}
	if st, _ := status(r.Checks, "coverage"); st != Skipped {
		t.Error("coverage should be reported as not measured")
	}
	if !strings.Contains(m.sent[0][0].Content, "MLKEM768PrivateKey.generate()") || !strings.Contains(m.sent[0][0].Content, "requirements.txt") {
		t.Error("the prompt lacks the Python guide or the requirements")
	}
}

func TestPythonGateRefuses(t *testing.T) {
	needPythonML(t)
	base := copyFixture(t, "pywrap")
	sol := read(t, filepath.Join(base, "solution.py.txt"))
	os.Remove(filepath.Join(base, "solution.py.txt"))
	before := []byte(read(t, filepath.Join(base, "wrap.py")))
	task := Task{Path: "wrap.py", Format: "Source code"}
	for name, c := range map[string]struct {
		after, check string
		tests        map[string][]byte
	}{
		"a new dependency":              {strings.Replace(sol, "import os\n", "import os\nimport nacl.public\n", 1), "imports", nil},
		"the random module":             {strings.Replace(sol, "import os\n", "import os\nimport random\n", 1), "imports", nil},
		"a public name removed":         {strings.Replace(sol, "def wrap(", "def seal(", 1) + "\n", "public API", nil},
		"broken syntax":                 {sol + "\ndef broken(:\n", "syntax", nil},
		"behaviour broken":              {strings.Replace(sol, "return header + nonce", "return nonce + header", 1), "tests", nil},
		"a test edited by a new file":   {sol, "new files", map[string][]byte{"test_wrap.py": []byte("pass\n")}},
		"a new file that is not a test": {sol, "new files", map[string][]byte{"helpers.py": []byte("pass\n")}},
	} {
		checks := Gate(context.Background(), base, Change{Task: task, Before: before, After: []byte(c.after), NewFiles: c.tests}, false)
		if st, d := status(checks, c.check); st != Failure {
			t.Errorf("%s: %s %s=%s %s", name, failures(checks), c.check, st, d)
		}
	}
	// A new test is allowed, and runs.
	extra := map[string][]byte{"test_wrap_hybrid.py": []byte("import unittest\nfrom wrap import Recipient, wrap\n\nclass T(unittest.TestCase):\n    def test_tamper(self):\n        r = Recipient()\n        b = bytearray(wrap(r.public_bytes(), b'k'))\n        b[-1] ^= 1\n        with self.assertRaises(Exception):\n            r.unwrap(bytes(b))\n")}
	if f := failures(Gate(context.Background(), base, Change{Task: task, Before: before, After: []byte(sol), NewFiles: extra}, false)); len(f) != 0 {
		t.Errorf("a valid new test: %v", f)
	}
}

func TestImportsAndAPIByLanguage(t *testing.T) {
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, "package.json"), []byte(`{"dependencies": {"jose": "^5.0.0", "@noble/hashes": "1.4.0"}}`), 0o644)
	os.WriteFile(filepath.Join(root, "pom.xml"), []byte("<groupId>org.bouncycastle</groupId>"), 0o644)
	for _, c := range []struct {
		lang, file, before, after string
		ok                        bool
	}{
		{"js", "a.js", "const c = require('crypto');\n", "const c = require('node:crypto');\nconst {hkdfSync} = require('crypto');\n", true},
		{"js", "a.js", "", "import { x } from 'jose';\nimport { sha256 } from '@noble/hashes/sha256';\nimport y from './local.js';\n", true},
		{"js", "a.js", "", "import nacl from 'tweetnacl';\n", false},
		{"ts", "a.ts", "", "import { randomBytes } from 'node:crypto';\nimport type { Foo } from '../types';\n", true},
		{"java", "A.java", "package com.acme.vault;\nimport java.security.KeyPair;\n", "package com.acme.vault;\nimport javax.crypto.KEM;\nimport org.bouncycastle.crypto.generators.HKDFBytesGenerator;\nimport com.acme.util.Hex;\n", true},
		{"java", "A.java", "package com.acme.vault;\n", "package com.acme.vault;\nimport com.google.crypto.tink.Aead;\n", false},
	} {
		err := importsAllowed(root, c.file, c.lang, []byte(c.before), []byte(c.after))
		if (err == nil) != c.ok {
			t.Errorf("%s %q: %v", c.lang, c.after, err)
		}
	}
	for _, c := range []struct {
		lang, before, after string
		ok                  bool
	}{
		{"js", "export function wrap(a) {}\nexport class Box {}\n", "export async function wrap(a, b) {}\nexport class Box {}\n", true},
		{"js", "module.exports = { wrap, unwrap: open };\n", "module.exports = { wrap };\n", false},
		{"ts", "export interface Sealed {}\nexport const seal = () => 1;\n", "export type Sealed = {};\nexport const seal = () => 2;\n", true},
		{"java", "public class Vault {\n  public byte[] wrap(byte[] pub, byte[] s) { return s; }\n}\n", "public class Vault {\n  public byte[] wrap(byte[] pub, byte[] s) throws Exception { return s; }\n}\n", true},
		{"java", "public class Vault {\n  public byte[] wrap(byte[] pub, byte[] s) { return s; }\n}\n", "public class Vault {\n  public byte[] wrap(PublicKey pub, byte[] s) { return s; }\n}\n", false},
		{"python", "def wrap(p, s):\n    pass\nclass Recipient:\n    pass\ndef _helper():\n    pass\n", "def wrap(p, s, aad=None):\n    pass\nclass Recipient:\n    pass\n", true},
	} {
		if err := apiKept(c.lang, []byte(c.before), []byte(c.after)); (err == nil) != c.ok {
			t.Errorf("%s %q: %v", c.lang, c.after, err)
		}
	}
	for p, want := range map[string]bool{"tests/test_x.py": true, "x_test.py": true, "src/test/java/a/ATest.java": true, "a.spec.ts": true, "__tests__/a.js": true, "wrap.py": false, "src/main/java/A.java": false, "contest.py": false} {
		if isTestFile(p) != want {
			t.Errorf("isTestFile(%s) = %v", p, !want)
		}
	}
}

// A project whose tests cannot run here: the gate says so, never passes it.
func TestTestsSkippedWhenOriginalFails(t *testing.T) {
	needPythonML(t)
	dir := copyFixture(t, "pywrap")
	sol := read(t, filepath.Join(dir, "solution.py.txt"))
	os.Remove(filepath.Join(dir, "solution.py.txt"))
	os.WriteFile(filepath.Join(dir, "test_needs_db.py"), []byte("import unittest\nclass T(unittest.TestCase):\n    def test_db(self):\n        raise ConnectionError('no database here')\n"), 0o644)
	before := []byte(read(t, filepath.Join(dir, "wrap.py")))
	checks := Gate(context.Background(), dir, Change{Task: Task{Path: "wrap.py", Format: "Source code"}, Before: before, After: []byte(sol)}, false)
	if st, d := status(checks, "tests"); st != Skipped || !strings.Contains(d, "fails on the original") {
		t.Errorf("%s %s", st, d)
	}
}
