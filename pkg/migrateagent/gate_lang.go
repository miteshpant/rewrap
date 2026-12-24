// SPDX-License-Identifier: FSL-1.1-ALv2

package migrateagent

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// language of a source file the gate knows, or "".
func language(p string) string {
	switch strings.ToLower(path.Ext(p)) {
	case ".go":
		return "go"
	case ".py":
		return "python"
	case ".js", ".mjs", ".cjs", ".jsx":
		return "js"
	case ".ts", ".tsx", ".mts", ".cts":
		return "ts"
	case ".java":
		return "java"
	}
	return ""
}

var reTestName = regexp.MustCompile(`(?i)(_test\.go|^test_[^/]*\.py|_test\.py|\.(test|spec)\.[cm]?[jt]sx?|Tests?\.java|^conftest\.py)$`)

// isTestFile: a test by name or by folder, in any language the gate knows.
func isTestFile(p string) bool {
	p = "/" + strings.TrimPrefix(p, "/")
	return reTestName.MatchString(path.Base(p)) || strings.Contains(p, "/testdata/") || strings.Contains(p, "/__tests__/") ||
		strings.Contains(p, "/src/test/") || strings.Contains(p, "/tests/") || strings.Contains(p, "/test/")
}

// ---------------------------------------------------------------- imports

var (
	rePyImport   = regexp.MustCompile(`(?m)^[ \t]*(?:from[ \t]+(\.*[\w.]*)[ \t]+import|import[ \t]+([\w., \t]+))`)
	reJSImport   = regexp.MustCompile(`(?:\bfrom[ \t]*|\bimport[ \t]*\(?[ \t]*|\brequire[ \t]*\([ \t]*)["']([^"'\n]+)["']`)
	reJavaImport = regexp.MustCompile(`(?m)^[ \t]*import[ \t]+(?:static[ \t]+)?([\w.]+)(?:\.\*)?[ \t]*;`)
	reJavaPkg    = regexp.MustCompile(`(?m)^[ \t]*package[ \t]+([\w.]+)[ \t]*;`)
)

// imports returns the modules a file imports: Python top-level modules,
// JS/TS package names, Java packages (two leading segments).
func imports(lang, src string) map[string]bool {
	out := map[string]bool{}
	switch lang {
	case "python":
		for _, m := range rePyImport.FindAllStringSubmatch(src, -1) {
			if m[1] != "" {
				if !strings.HasPrefix(m[1], ".") {
					out[strings.SplitN(m[1], ".", 2)[0]] = true
				}
				continue
			}
			for _, part := range strings.Split(m[2], ",") {
				f := strings.Fields(part)
				if len(f) > 0 {
					out[strings.SplitN(f[0], ".", 2)[0]] = true
				}
			}
		}
	case "js", "ts":
		for _, m := range reJSImport.FindAllStringSubmatch(src, -1) {
			spec := m[1]
			if strings.HasPrefix(spec, ".") || strings.HasPrefix(spec, "/") {
				continue // the project's own files
			}
			spec = strings.TrimPrefix(spec, "node:")
			parts := strings.Split(spec, "/")
			name := parts[0]
			if strings.HasPrefix(name, "@") && len(parts) > 1 {
				name += "/" + parts[1]
			}
			out[name] = true
		}
	case "java":
		for _, m := range reJavaImport.FindAllStringSubmatch(src, -1) {
			out[javaRoot(m[1])] = true
		}
	}
	return out
}

func javaRoot(p string) string {
	s := strings.Split(p, ".")
	if len(s) > 2 {
		s = s[:2]
	}
	return strings.Join(s, ".")
}

// declared returns the dependencies a project declares, lower-cased, so a
// change may use a library the project already depends on.
func declared(root, lang string) map[string]bool {
	out := map[string]bool{}
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(root, name))
		if err != nil || len(b) > 1<<20 {
			return ""
		}
		return string(b)
	}
	switch lang {
	case "python":
		re := regexp.MustCompile(`(?m)^[ \t]*["']?([A-Za-z0-9][A-Za-z0-9._-]*)`)
		for _, f := range []string{"requirements.txt", "requirements.in", "pyproject.toml", "Pipfile", "setup.cfg"} {
			for _, m := range re.FindAllStringSubmatch(read(f), -1) {
				out[strings.ReplaceAll(strings.ToLower(m[1]), "-", "_")] = true
			}
		}
	case "js", "ts":
		re := regexp.MustCompile(`"((?:@[\w.-]+/)?[\w.-]+)"[ \t]*:[ \t]*"`)
		for _, m := range re.FindAllStringSubmatch(read("package.json"), -1) {
			out[m[1]] = true
		}
	case "java":
		build := read("pom.xml") + read("build.gradle") + read("build.gradle.kts") + read("gradle/libs.versions.toml")
		if strings.Contains(build, "org.bouncycastle") {
			out["org.bouncycastle"] = true
		}
	}
	return out
}

// importsAllowed: a change may import the standard library, the
// project's own code and declared dependencies, and anything the file
// already imported; nothing new from elsewhere.
func importsAllowed(root, file, lang string, before, after []byte) error {
	had := imports(lang, string(before))
	dec := declared(root, lang)
	own := ""
	if lang == "java" {
		if m := reJavaPkg.FindStringSubmatch(string(after)); m != nil {
			own = javaRoot(m[1])
		}
	}
	var bad []string
	for imp := range imports(lang, string(after)) {
		ok := had[imp]
		switch lang {
		case "python":
			ok = ok || pythonStdlib[imp] || dec[strings.ToLower(imp)] || localPython(root, file, imp)
			ok = ok && imp != "random" // never for anything secret
		case "js", "ts":
			ok = ok || nodeBuiltins[imp] || dec[imp]
		case "java":
			ok = ok || strings.HasPrefix(imp, "java.") || strings.HasPrefix(imp, "javax.") || imp == own || dec[imp]
		}
		if !ok {
			bad = append(bad, imp)
		}
	}
	sort.Strings(bad)
	if len(bad) > 0 {
		return fmt.Errorf("new imports the project does not already use or declare: %s (the agent adds no dependencies)", strings.Join(bad, ", "))
	}
	return nil
}

func localPython(root, file, mod string) bool {
	for _, dir := range []string{root, filepath.Join(root, filepath.FromSlash(path.Dir(file)))} {
		if _, err := os.Stat(filepath.Join(dir, mod+".py")); err == nil {
			return true
		}
		if fi, err := os.Stat(filepath.Join(dir, mod)); err == nil && fi.IsDir() {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- API

var (
	rePyPublic   = regexp.MustCompile(`(?m)^(?:async[ \t]+)?(def|class)[ \t]+([A-Za-z]\w*)`)
	reJSExport   = regexp.MustCompile(`(?m)^[ \t]*export[ \t]+(?:default[ \t]+)?(?:async[ \t]+)?(?:function\*?|class|const|let|var|interface|type|enum)[ \t]+([A-Za-z_$][\w$]*)`)
	reJSExports  = regexp.MustCompile(`(?m)\b(?:module\.)?exports\.([A-Za-z_$][\w$]*)[ \t]*=`)
	reJSModObj   = regexp.MustCompile(`(?s)module\.exports[ \t]*=[ \t]*\{([^}]*)\}`)
	reJavaPublic = regexp.MustCompile(`(?m)\bpublic[ \t]+(?:(?:static|final|abstract|synchronized|default)[ \t]+)*(?:(class|interface|record|enum)[ \t]+(\w+)|([\w<>\[\],.? \t]+?)[ \t]+(\w+)[ \t]*\(([^)]*)\))`)
)

// publicNames lists what other code can use: names for Python and JS/TS,
// names with parameter types for Java.
func publicNames(lang, src string) map[string]string {
	out := map[string]string{}
	switch lang {
	case "python":
		for _, m := range rePyPublic.FindAllStringSubmatch(src, -1) {
			out[m[1]+" "+m[2]] = m[1]
		}
	case "js", "ts":
		for _, m := range reJSExport.FindAllStringSubmatch(src, -1) {
			out["export "+m[1]] = "export"
		}
		for _, m := range reJSExports.FindAllStringSubmatch(src, -1) {
			out["export "+m[1]] = "export"
		}
		for _, m := range reJSModObj.FindAllStringSubmatch(src, -1) {
			for _, part := range strings.Split(m[1], ",") {
				name := strings.TrimSpace(strings.SplitN(part, ":", 2)[0])
				if name != "" {
					out["export "+name] = "export"
				}
			}
		}
	case "java":
		for _, m := range reJavaPublic.FindAllStringSubmatch(src, -1) {
			if m[2] != "" {
				out[m[1]+" "+m[2]] = m[1]
				continue
			}
			var types []string
			for _, p := range strings.Split(m[5], ",") {
				f := strings.Fields(strings.ReplaceAll(p, "final ", ""))
				if len(f) >= 2 {
					types = append(types, strings.Join(f[:len(f)-1], " "))
				}
			}
			out["method "+m[4]] = strings.Join(strings.Fields(m[3]), " ") + " (" + strings.Join(types, ", ") + ")"
		}
	}
	return out
}

func apiKept(lang string, before, after []byte) error {
	a, b := publicNames(lang, string(before)), publicNames(lang, string(after))
	var lost []string
	for k, sig := range a {
		switch got, ok := b[k]; {
		case !ok:
			lost = append(lost, k+" was removed")
		case lang == "java" && got != sig:
			lost = append(lost, fmt.Sprintf("%s changed from %s to %s", k, sig, got))
		}
	}
	sort.Strings(lost)
	if len(lost) > 0 {
		return fmt.Errorf("callers would break: %s", strings.Join(lost, "; "))
	}
	return nil
}

// ---------------------------------------------------------------- tests

// projectTests is how a language's tests run, by what the project has.
func projectTests(lang, dir string) (string, []string) {
	has := func(f string) bool { _, err := os.Stat(filepath.Join(dir, f)); return err == nil }
	which := func(b string) bool { _, err := exec.LookPath(b); return err == nil }
	switch lang {
	case "python":
		if !which("python3") {
			return "", nil
		}
		if exec.Command("python3", "-I", "-c", "import pytest").Run() == nil {
			return "python3 -m pytest", []string{"python3", "-m", "pytest", "-v", "-rA", "-p", "no:cacheprovider"}
		}
		return "python3 -m unittest", []string{"python3", "-m", "unittest", "discover", "-v"}
	case "js", "ts":
		if !which("node") {
			return "", nil
		}
		if has("package.json") && has("node_modules") && which("npm") {
			return "npm test", []string{"npm", "test", "--silent", "--offline"}
		}
		return "node --test", []string{"node", "--test", "--test-reporter=tap"}
	case "java":
		if has("pom.xml") && which("mvn") {
			return "mvn -o test", []string{"mvn", "-o", "-B", "test"}
		}
		if (has("build.gradle") || has("build.gradle.kts")) && which("gradle") {
			return "gradle --offline test", []string{"gradle", "--offline", "-q", "test"}
		}
	}
	return "", nil
}

// syntaxCheck runs the language's own parser on the new file.
func syntaxCheck(ctx context.Context, lang, file string) (string, error, bool) {
	var argv []string
	switch lang {
	case "python":
		argv = []string{"python3", "-I", "-c", "import ast,sys; ast.parse(open(sys.argv[1],'rb').read(), sys.argv[1])", file}
	case "js":
		argv = []string{"node", "--check", file}
	default:
		return "", nil, false
	}
	if _, err := exec.LookPath(argv[0]); err != nil {
		return argv[0] + " is not installed", nil, false
	}
	c, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(c, argv[0], argv[1:]...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s: %s", argv[0], firstLines(string(out), 4)), true
	}
	return argv[0] + " parses the file", nil, true
}

// langChecks gates a change to Python, JS/TS or Java code.
func langChecks(ctx context.Context, root, lang string, c Change, add func(string, error, string), skip func(string, string)) {
	t := c.Task
	var imp error
	for p, b := range mergeFiles(t.Path, c.After, c.NewFiles) {
		before := c.Before
		if p != t.Path {
			before = nil
		}
		if err := importsAllowed(root, p, lang, before, b); err != nil && imp == nil {
			imp = err
		}
	}
	add("imports", imp, "standard library, the project's own code and its declared dependencies only")
	add("public API", apiKept(lang, c.Before, c.After), "every public name kept")
	skip("coverage", "measured for Go only")

	tmp, err := os.MkdirTemp("", "rewrap-fix-")
	if err != nil {
		add("tests", err, "")
		return
	}
	defer os.RemoveAll(tmp)
	before, after := filepath.Join(tmp, "before"), filepath.Join(tmp, "after")
	if err := copyModule(root, before); err != nil {
		skip("tests", "the project is too large to copy: "+err.Error())
		return
	}
	if err := copyModule(root, after); err != nil {
		skip("tests", err.Error())
		return
	}
	// Installed JS packages are shared, not copied.
	if abs, err := filepath.Abs(filepath.Join(root, "node_modules")); err == nil {
		if fi, err := os.Stat(abs); err == nil && fi.IsDir() {
			os.Symlink(abs, filepath.Join(before, "node_modules"))
			os.Symlink(abs, filepath.Join(after, "node_modules"))
		}
	}
	for p, b := range mergeFiles(t.Path, c.After, c.NewFiles) {
		dst := filepath.Join(after, filepath.FromSlash(p))
		os.MkdirAll(filepath.Dir(dst), 0o755)
		if err := os.WriteFile(dst, b, 0o644); err != nil {
			add("tests", err, "")
			return
		}
	}
	if msg, err, ran := syntaxCheck(ctx, lang, filepath.Join(after, filepath.FromSlash(t.Path))); ran {
		add("syntax", err, msg)
		if err != nil {
			return
		}
	} else if msg != "" {
		skip("syntax", msg)
	}

	name, argv := projectTests(lang, before)
	if argv == nil {
		skip("tests", "no way to run this project's tests here (the build tool is not installed)")
		return
	}
	sb := theSandbox()
	if c.FromModel && !sb.ok && !c.AllowUnsandboxed {
		skip("tests", "a model's code runs only in a sandbox (Linux user namespaces), which this system does not offer; run with --allow-unsandboxed to run it anyway")
		return
	}
	home := filepath.Join(tmp, "home")
	os.MkdirAll(home, 0o755)
	run := func(dir string) (string, error) {
		cc, cancel := context.WithTimeout(ctx, 10*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(cc, argv[0], argv[1:]...)
		if c.FromModel && sb.ok {
			cmd = sb.command(cc, tmp, argv)
		}
		cmd.Dir = dir
		cmd.Env = append(goEnv(home), "PYTHONDONTWRITEBYTECODE=1", "npm_config_offline=true", "CI=1")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	// The original must pass where it is, or the run proves nothing about
	// the change (missing packages, services, credentials).
	if out, err := run(before); err != nil {
		skip("tests", fmt.Sprintf("%s fails on the original here too, so it cannot judge the change: %s", name, firstLines(out, 2)))
		return
	}
	out, err := run(after)
	if err != nil {
		detail := firstLines(out, 8)
		if c.FromModel {
			// A model's tests print what they like: only names go back.
			detail = "failing: " + strings.Join(failingTests(lang, out), ", ")
		}
		add("tests", fmt.Errorf("%s passes on the original and fails with the change (%s)", name, detail), "")
		return
	}
	want := langTestNames(lang, before)
	if missing := missingNames(lang, want, out); len(missing) > 0 {
		add("tests", fmt.Errorf("the repository's tests did not all run and pass (%s): a change may not switch tests off", strings.Join(missing, ", ")), "")
		return
	}
	if len(want) == 0 && !anyTestRan(lang, out) {
		skip("tests", "no test ran")
		return
	}
	add("tests", nil, fmt.Sprintf("%s passes, as on the original; all %d of the repository's tests ran and passed", name, len(want)))
}

var (
	rePyTestDef = regexp.MustCompile(`(?m)^\s*(?:async\s+)?def (test\w*)\s*\(`)
	reJSTestDef = regexp.MustCompile(`\b(?:test|it)\s*\(\s*(['"])([^'"\n]+)['"]`)
)

// langTestNames lists the tests the repository's own test files define.
func langTestNames(lang, dir string) []string {
	var names []string
	seen := map[string]bool{}
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() && (d.Name() == "node_modules" || d.Name() == ".git") {
			return filepath.SkipDir
		}
		rel, _ := filepath.Rel(dir, p)
		if d.IsDir() || !isTestFile(filepath.ToSlash(rel)) || language(p) != lang && !(lang == "ts" && language(p) == "js") {
			return nil
		}
		b, _ := os.ReadFile(p)
		var found [][]string
		switch lang {
		case "python":
			for _, m := range rePyTestDef.FindAllStringSubmatch(string(b), -1) {
				found = append(found, []string{m[1]})
			}
		case "js", "ts":
			for _, m := range reJSTestDef.FindAllStringSubmatch(string(b), -1) {
				found = append(found, []string{m[2]})
			}
		}
		for _, f := range found {
			if !seen[f[0]] {
				seen[f[0]] = true
				names = append(names, f[0])
			}
		}
		return nil
	})
	sort.Strings(names)
	return names
}

// passedIn reports whether the runner's output shows a test passing.
func passedIn(lang, name, out string) bool {
	switch lang {
	case "python":
		return regexp.MustCompile(`::` + regexp.QuoteMeta(name) + ` PASSED|(?m)^` + regexp.QuoteMeta(name) + ` \(.*\) \.\.\. ok\s*$`).MatchString(out)
	case "js", "ts":
		return regexp.MustCompile(`(?m)^\s*ok \d+ - ` + regexp.QuoteMeta(name) + `\s*$`).MatchString(out)
	}
	return true
}

func missingNames(lang string, want []string, out string) []string {
	var m []string
	for _, n := range want {
		if !passedIn(lang, n, out) {
			m = append(m, n)
		}
	}
	if len(m) > 5 {
		m = append(m[:5], fmt.Sprintf("and %d more", len(m)-5))
	}
	return m
}

func anyTestRan(lang, out string) bool {
	switch lang {
	case "python":
		return regexp.MustCompile(` PASSED| \.\.\. ok\s*$|(?m)^Ran [1-9]`).MatchString(out)
	case "js", "ts":
		return regexp.MustCompile(`(?m)^# pass [1-9]`).MatchString(out)
	case "java":
		return regexp.MustCompile(`Tests run: [1-9]`).MatchString(out)
	}
	return false
}

func failingTests(lang, out string) []string {
	var re *regexp.Regexp
	switch lang {
	case "python":
		re = regexp.MustCompile(`(?m)(?:::(\w+) FAILED|^(?:FAIL|ERROR): (\w+))`)
	case "js", "ts":
		re = regexp.MustCompile(`(?m)^\s*not ok \d+ - ([^\n#]+)`)
	case "java":
		re = regexp.MustCompile(`(?m)^\[ERROR\]\s+(\w+\.\w+)`)
	}
	var names []string
	if re != nil {
		for _, m := range re.FindAllStringSubmatch(out, 20) {
			for _, g := range m[1:] {
				if g != "" {
					names = append(names, strings.TrimSpace(g))
				}
			}
		}
	}
	if len(names) == 0 {
		return []string{"(names not found; a model's test output is not sent back)"}
	}
	return names
}
