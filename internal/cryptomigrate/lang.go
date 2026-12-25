// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func isTest(p string) bool {
	b := filepath.Base(p)
	return strings.HasSuffix(b, "_test.go") || strings.HasPrefix(b, "test_") && strings.HasSuffix(b, ".py") || strings.HasSuffix(b, ".test.js") || strings.HasSuffix(b, ".test.ts") || strings.HasSuffix(b, "Test.java")
}

// Runtimes the Python and Node.js tasks need. REWRAP_PYTHON and
// REWRAP_NODE name them when they are not python3 and node on the PATH.
func pythonBin() string {
	if p := os.Getenv("REWRAP_PYTHON"); p != "" {
		return p
	}
	return "python3"
}

func nodeBin() string {
	if p := os.Getenv("REWRAP_NODE"); p != "" {
		return p
	}
	return "node"
}

// runtimeReady says whether a task's runtime is here: Python with
// cryptography 47 or later, or Node.js 24.7 or later.
func runtimeReady(platform string) error {
	switch platform {
	case "java-bc":
		if _, err := exec.LookPath("javac"); err != nil {
			return errors.New("needs javac (JDK 11 or later) and the Bouncy Castle 1.79 jar in REWRAP_BCPROV")
		}
		if fi, err := os.Stat(os.Getenv("REWRAP_BCPROV")); err != nil || fi.IsDir() {
			return errors.New("needs the Bouncy Castle 1.79 jar (bcprov-jdk18on) in REWRAP_BCPROV")
		}
	case "go-mldsa":
		cmd := exec.Command("go", "doc", "crypto/mldsa")
		cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local")
		cmd.Dir = os.TempDir()
		if cmd.Run() != nil {
			return errors.New("needs Go 1.27 or later (crypto/mldsa) as the go command")
		}
	case "python":
		if exec.Command(pythonBin(), "-I", "-c", "from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey").Run() != nil {
			return errors.New("needs python3 with cryptography 47 or later (set REWRAP_PYTHON)")
		}
	case "node":
		out, err := exec.Command(nodeBin(), "-p", "process.versions.node").Output()
		if err != nil {
			return errors.New("needs Node.js 24.7 or later (set REWRAP_NODE)")
		}
		v := strings.Split(strings.TrimSpace(string(out)), ".")
		maj, _ := strconv.Atoi(v[0])
		min := 0
		if len(v) > 1 {
			min, _ = strconv.Atoi(v[1])
		}
		if maj < 24 || maj == 24 && min < 7 {
			return fmt.Errorf("needs Node.js 24.7 or later, found %s (set REWRAP_NODE)", strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// langTest runs the repository's tests and the hidden ones on a copy.
func langTest(ctx context.Context, kind, taskDir, dir string) error {
	platform := map[string]string{"py_test": "python", "node_test": "node", "java_test": "java-bc"}[kind]
	if err := runtimeReady(platform); err != nil {
		return err
	}
	cp, err := os.MkdirTemp("", "cmb-test-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(cp)
	if err := copyTree(dir, cp); err != nil {
		return err
	}
	if err := copyHidden(filepath.Join(taskDir, "hidden"), cp); err != nil {
		return err
	}
	if kind == "java_test" {
		return javaTest(ctx, cp)
	}
	lang := map[string]string{"py_test": "python", "node_test": "js"}[kind]
	want := testNames(lang, filepath.Join(taskDir, "hidden"), filepath.Join(taskDir, "repo"))
	argv := []string{pythonBin(), "-m", "unittest", "discover", "-v"}
	if kind == "node_test" {
		argv = []string{nodeBin(), "--test", "--test-reporter=tap"}
	}
	c, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(c, argv[0], argv[1:]...)
	cmd.Dir = cp
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %s", strings.Join(argv[:2], " "), firstLines(string(out), 8))
	}
	return allPassed(lang, want, string(out))
}

var (
	reGoTest = regexp.MustCompile(`(?m)^func (Test\w*)\(`)
	rePyTest = regexp.MustCompile(`(?m)^\s*def (test\w*)\s*\(`)
	reJSTest = regexp.MustCompile(`\b(?:test|it)\s*\(\s*['"]([^'"\n]+)['"]`)
)

// testNames lists the tests the hidden folder and the original repository
// define: each must be seen passing, so a new file cannot switch them off.
func testNames(lang string, dirs ...string) []string {
	seen := map[string]bool{}
	var names []string
	for _, d := range dirs {
		filepath.WalkDir(d, func(p string, e os.DirEntry, err error) error {
			if err != nil || e.IsDir() {
				return nil
			}
			base := strings.TrimSuffix(filepath.Base(p), ".hidden") // hidden tests are stored as name.hidden
			var re *regexp.Regexp
			switch {
			case lang == "go" && strings.HasSuffix(base, "_test.go"):
				re = reGoTest
			case lang == "python" && strings.HasPrefix(base, "test") && strings.HasSuffix(base, ".py"):
				re = rePyTest
			case lang == "js" && (strings.Contains(base, ".test.") || strings.HasPrefix(base, "test")) && strings.HasSuffix(base, "js"):
				re = reJSTest
			default:
				return nil
			}
			b, _ := os.ReadFile(p)
			for _, m := range re.FindAllStringSubmatch(string(b), -1) {
				if !seen[m[1]] {
					seen[m[1]] = true
					names = append(names, m[1])
				}
			}
			return nil
		})
	}
	return names
}

// allPassed: every wanted test is reported as passing in the output.
func allPassed(lang string, want []string, out string) error {
	passed := map[string]bool{}
	switch lang {
	case "go":
		for _, line := range strings.Split(out, "\n") {
			var ev struct{ Action, Test string }
			if json.Unmarshal([]byte(line), &ev) == nil && ev.Action == "pass" && ev.Test != "" {
				passed[ev.Test] = true
			}
		}
	case "python":
		for _, m := range regexp.MustCompile(`(?m)^(test\w*) \(.*\) \.\.\. ok\s*$`).FindAllStringSubmatch(out, -1) {
			passed[m[1]] = true
		}
	case "js":
		for _, m := range regexp.MustCompile(`(?m)^\s*ok \d+ - (.+?)\s*$`).FindAllStringSubmatch(out, -1) {
			passed[m[1]] = true
		}
	}
	var missing []string
	for _, n := range want {
		if !passed[n] {
			missing = append(missing, n)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("tests that did not run and pass: %s", strings.Join(missing, ", "))
	}
	return nil
}

// goPlain returns the text of go test -json output, for error messages.
func goPlain(out string) string {
	var b strings.Builder
	for _, line := range strings.Split(out, "\n") {
		var ev struct{ Action, Output string }
		if json.Unmarshal([]byte(line), &ev) == nil {
			if ev.Action == "output" {
				b.WriteString(ev.Output)
			}
			continue
		}
		b.WriteString(line + "\n")
	}
	return b.String()
}

var (
	rePyImp = regexp.MustCompile(`(?m)^[ \t]*(?:from[ \t]+([\w]+)[\w.]*[ \t]+import|import[ \t]+([\w]+))`)
	reJSReq = regexp.MustCompile(`(?:require\(|from[ \t]+|import[ \t]+)["']([^"']+)["']`)
)

// noNewDeps: Python imports only the standard library, cryptography and
// the task's own modules; Node.js only node: built-ins and its own files.
func noNewDeps(dir string) error {
	var err error
	filepath.WalkDir(dir, func(p string, d os.DirEntry, werr error) error {
		if werr != nil || d.IsDir() || err != nil {
			return nil
		}
		b, _ := os.ReadFile(p)
		switch filepath.Ext(p) {
		case ".py":
			std, _ := exec.Command(pythonBin(), "-I", "-c", "import sys; print(' '.join(sys.stdlib_module_names))").Output()
			stdlib := map[string]bool{}
			for _, n := range strings.Fields(string(std)) {
				stdlib[n] = true
			}
			for _, m := range rePyImp.FindAllStringSubmatch(string(b), -1) {
				mod := m[1] + m[2]
				if mod == "random" {
					err = fmt.Errorf("%s imports random: never for anything secret", filepath.Base(p))
					return nil
				}
				if _, local := os.Stat(filepath.Join(dir, mod+".py")); local == nil || mod == "cryptography" || stdlib[mod] {
					continue
				}
				err = fmt.Errorf("%s imports %s: only the standard library and cryptography", filepath.Base(p), mod)
				return nil
			}
		case ".java":
			for _, m := range regexp.MustCompile(`(?m)^[ \t]*import[ \t]+(?:static[ \t]+)?([\w.]+)`).FindAllStringSubmatch(string(b), -1) {
				if !strings.HasPrefix(m[1], "java.") && !strings.HasPrefix(m[1], "javax.") && !strings.HasPrefix(m[1], "org.bouncycastle.") {
					err = fmt.Errorf("%s imports %s: only the JDK and Bouncy Castle, which the project declares", filepath.Base(p), m[1])
					return nil
				}
			}
		case ".js", ".ts":
			for _, m := range reJSReq.FindAllStringSubmatch(string(b), -1) {
				if !strings.HasPrefix(m[1], "node:") && !strings.HasPrefix(m[1], "./") && !strings.HasPrefix(m[1], "../") {
					err = fmt.Errorf("%s requires %s: only node: built-ins", filepath.Base(p), m[1])
					return nil
				}
			}
		}
		return nil
	})
	return err
}

var (
	reNodeReq = regexp.MustCompile(`"engines"[\s]*:[\s]*\{[^}]*"node"[\s]*:[\s]*"[^"]+"`)
	rePyReq   = regexp.MustCompile(`(?m)^[^#\n]*\bcryptography\b`)
)

// requirementKept: the fix raises the requirement, it does not delete it,
// which would leave whatever version is installed.
func requirementKept(p string, b []byte) error {
	base := strings.ToLower(filepath.Base(p))
	switch {
	case base == "package.json" && !reNodeReq.Match(b):
		return errors.New("the Node.js requirement (engines.node) is gone: raise it, do not delete it")
	case (base == ".nvmrc" || base == ".node-version") && strings.TrimSpace(string(b)) == "":
		return errors.New(base + " is empty: raise the version, do not delete it")
	case (strings.HasPrefix(base, "requirements") || strings.HasPrefix(base, "constraints") || base == "pyproject.toml" || base == "pipfile") && !rePyReq.Match(b):
		return errors.New("the cryptography requirement is gone: raise it, do not delete it")
	}
	return nil
}

// javaTest compiles every .java file with the Bouncy Castle jar and runs
// each *Test class's main: a thrown error fails it.
func javaTest(ctx context.Context, dir string) error {
	srcs, _ := filepath.Glob(filepath.Join(dir, "*.java"))
	out := filepath.Join(dir, "classes")
	c, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	args := append([]string{"-cp", os.Getenv("REWRAP_BCPROV"), "-d", out}, srcs...)
	if b, err := exec.CommandContext(c, "javac", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("javac: %s", firstLines(string(b), 6))
	}
	cp := out + string(os.PathListSeparator) + os.Getenv("REWRAP_BCPROV")
	ran := 0
	for _, s := range srcs {
		name := strings.TrimSuffix(filepath.Base(s), ".java")
		if !strings.HasSuffix(name, "Test") {
			continue
		}
		ran++
		if b, err := exec.CommandContext(c, "java", "-cp", cp, name).CombinedOutput(); err != nil {
			return fmt.Errorf("%s: %s", name, firstLines(string(b), 6))
		}
	}
	if ran == 0 {
		return errors.New("no test class")
	}
	return nil
}
