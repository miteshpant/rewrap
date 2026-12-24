// SPDX-License-Identifier: FSL-1.1-ALv2

package migrateagent

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

// Check is one gate check on a change.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"` // passed, failed or skipped
	Detail string `json:"detail,omitempty"`
}

const (
	Passed  = "passed"
	Failure = "failed"
	Skipped = "skipped" // could not be run here (a tool is missing); never counts as passed
)

// Change is what the gate judges: one file changed, and new test files.
type Change struct {
	Task     Task
	Before   []byte
	After    []byte
	NewFiles map[string][]byte // new _test.go files, relative paths
}

// Gate thresholds for Go changes.
const (
	minChangedCoverage = 0.5 // of the changed statements
)

// Gate runs every check that applies to a change. A change is offered
// only when none failed. Skipped checks are reported, so a reviewer knows
// what was not proved.
func Gate(ctx context.Context, root string, c Change, noBuild bool) []Check {
	var out []Check
	add := func(name string, err error, detail string) {
		ch := Check{Name: name, Status: Passed, Detail: detail}
		if err != nil {
			ch.Status, ch.Detail = Failure, err.Error()
		}
		out = append(out, ch)
	}
	skip := func(name, why string) { out = append(out, Check{Name: name, Status: Skipped, Detail: why}) }
	t := c.Task

	if bytes.Equal(c.Before, c.After) {
		add("change", fmt.Errorf("no change"), "")
		return out
	}
	n := ChangedLines(c.Before, c.After)
	for _, b := range c.NewFiles {
		n += len(splitLines(string(b)))
	}
	add("size", errIf(n > maxChangedLines, "%d lines changed, more than %d: too large to review as one fix", n, maxChangedLines), fmt.Sprintf("%d lines", n))
	add("tests untouched", errIf(isTestFile(t.Path), "%s is a test: the agent never changes tests", t.Path), "no existing test was changed")
	add("new files", newFilesOK(root, t.Path, c.NewFiles), newFilesDetail(c.NewFiles))

	// Re-scan: the finding is gone, and neither the file nor a new file
	// has a finding.
	var rescan error
	if f := scan.Detect(t.Path, c.After, scan.Options{}); f != nil && (f.QuantumVulnerable || f.Risk >= algo.RiskMedium) {
		rescan = fmt.Errorf("Rewrap still reports %s: %s", f.Format, f.Detail)
	}
	for p, b := range c.NewFiles {
		if f := scan.Detect(p, b, scan.Options{}); rescan == nil && f != nil && (f.QuantumVulnerable || f.Risk >= algo.RiskMedium) {
			rescan = fmt.Errorf("the new file %s has a finding: %s", p, f.Detail)
		}
	}
	add("re-scan", rescan, "the finding is gone and nothing new is reported")

	switch {
	case t.Format == scan.FormatTLSConfig || t.Format == scan.FormatSSHConfig:
		add("compatibility", kexCompatible(t.Path, c.Before, c.After), "post-quantum first, classical fallback kept for older clients, no setting deleted")
		validate(ctx, t, c.Before, c.After, add, skip)
	case t.Format == scan.FormatManifest:
		add("requirement kept", requirementKept(t.Path, c.Before, c.After), "the requirement is raised, not deleted")
		if strings.EqualFold(path.Base(t.Path), "pom.xml") || strings.HasSuffix(t.Path, ".pom") {
			add("well-formed", wellFormedXML(c.After), "pom.xml parses")
		}
	case strings.HasSuffix(t.Path, ".go"):
		var imp error
		for p, b := range mergeFiles(t.Path, c.After, c.NewFiles) {
			if err := stdlibOnly(p, b); err != nil && imp == nil {
				imp = err
			}
		}
		add("imports", imp, "standard library only")
		add("public API", apiCompatible(c.Before, c.After), "every exported name keeps its signature")
		if reCurvePrefsAny.Match(c.After) {
			add("compatibility", curvesCompatible(c.After), "X25519MLKEM768 first, classical curves kept for older peers")
		}
		if noBuild {
			skip("build and tests", "not run (NoBuild)")
			return out
		}
		goChecks(ctx, root, c, add, skip)
	case language(t.Path) != "":
		if noBuild {
			skip("build and tests", "not run (NoBuild)")
			add("imports", importsAllowed(root, t.Path, language(t.Path), c.Before, c.After), "")
			add("public API", apiKept(language(t.Path), c.Before, c.After), "")
			return out
		}
		langChecks(ctx, root, language(t.Path), c, add, skip)
	}
	return out
}

func errIf(cond bool, f string, a ...any) error {
	if cond {
		return fmt.Errorf(f, a...)
	}
	return nil
}

func mergeFiles(p string, b []byte, more map[string][]byte) map[string][]byte {
	m := map[string][]byte{p: b}
	for k, v := range more {
		m[k] = v
	}
	return m
}

// newFilesOK: new files are Go tests next to the changed file that do not
// exist yet. Anything else a model proposes is refused.
func newFilesOK(root, changed string, files map[string][]byte) error {
	for p := range files {
		lang := language(changed)
		switch {
		case strings.Contains(p, "..") || path.IsAbs(p):
			return fmt.Errorf("%s: outside the repository", p)
		case language(p) != lang:
			return fmt.Errorf("%s: a new test must be in the same language as %s", p, changed)
		case lang == "go" && (!strings.HasSuffix(p, "_test.go") || path.Dir(p) != path.Dir(changed)):
			return fmt.Errorf("%s: only a new _test.go next to %s may be added", p, changed)
		case !isTestFile(p):
			return fmt.Errorf("%s: only new test files may be added", p)
		}
		if _, err := os.Lstat(filepath.Join(root, filepath.FromSlash(p))); err == nil {
			return fmt.Errorf("%s exists: existing tests are never changed", p)
		}
	}
	return nil
}

func newFilesDetail(files map[string][]byte) string {
	if len(files) == 0 {
		return "none"
	}
	var n []string
	for p := range files {
		n = append(n, p)
	}
	sort.Strings(n)
	return "new tests: " + strings.Join(n, ", ")
}

// kexCompatible: every key exchange list starts with a post-quantum group
// and keeps a classical one; no list was deleted; no OpenSSH "-" list
// takes the post-quantum methods out.
func kexCompatible(p string, before, after []byte) error {
	count := func(b []byte) (n int) {
		for _, s := range scan.KexSettings(p, b) {
			if !s.Removes {
				n++
			}
		}
		return
	}
	if a, b := count(before), count(after); b < a {
		return fmt.Errorf("%d key exchange settings before, %d after: deleting one leaves the library default, which may be classical", a, b)
	}
	for _, s := range scan.KexSettings(p, after) {
		if s.Removes {
			if s.PostQuantum {
				return fmt.Errorf("line %d still takes the post-quantum methods out", s.Line)
			}
			continue
		}
		if len(s.Groups) == 0 || !scan.IsPostQuantumGroup(s.Groups[0]) {
			return fmt.Errorf("line %d: %s comes first, not a post-quantum group", s.Line, strings.Join(s.Groups, ","))
		}
		classical := false
		for _, g := range s.Groups[1:] {
			classical = classical || !scan.IsPostQuantumGroup(g)
		}
		if !classical {
			return fmt.Errorf("line %d: no classical group left, so clients without post-quantum support cannot connect", s.Line)
		}
	}
	return nil
}

var reCurvePrefsAny = regexp.MustCompile(`CurvePreferences:\s*\[\]tls\.CurveID\{([^}]*)\}`)

func curvesCompatible(src []byte) error {
	for _, m := range reCurvePrefsAny.FindAllSubmatch(src, -1) {
		var names []string
		for _, f := range strings.FieldsFunc(string(m[1]), func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' }) {
			names = append(names, strings.TrimPrefix(f, "tls."))
		}
		if len(names) == 0 || names[0] != "X25519MLKEM768" {
			return fmt.Errorf("CurvePreferences{%s}: X25519MLKEM768 must come first", strings.Join(names, ", "))
		}
		if len(names) < 2 {
			return fmt.Errorf("CurvePreferences{X25519MLKEM768}: keep a classical curve for peers without post-quantum support")
		}
	}
	return nil
}

// exportedAPI maps each exported function, method and type of a Go file
// to its signature.
func exportedAPI(src []byte) (map[string]string, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "x.go", src, 0)
	if err != nil {
		return nil, err
	}
	print := func(n any) string {
		var b bytes.Buffer
		printer.Fprint(&b, fset, n)
		return strings.Join(strings.Fields(b.String()), " ")
	}
	api := map[string]string{}
	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			if !d.Name.IsExported() {
				continue
			}
			name := d.Name.Name
			if d.Recv != nil && len(d.Recv.List) > 0 {
				recv := print(d.Recv.List[0].Type)
				if !ast.IsExported(strings.TrimLeft(recv, "*")) {
					continue
				}
				name = recv + "." + name
			}
			api["func "+name] = print(d.Type)
		case *ast.GenDecl:
			for _, s := range d.Specs {
				switch s := s.(type) {
				case *ast.TypeSpec:
					if s.Name.IsExported() {
						api["type "+s.Name.Name] = "type" // its fields may change
					}
				case *ast.ValueSpec:
					for _, n := range s.Names {
						if n.IsExported() {
							api["value "+n.Name] = "value"
						}
					}
				}
			}
		}
	}
	return api, nil
}

func apiCompatible(before, after []byte) error {
	a, err := exportedAPI(before)
	if err != nil {
		return nil // the original does not parse: nothing to keep
	}
	b, err := exportedAPI(after)
	if err != nil {
		return fmt.Errorf("the new file does not parse: %v", err)
	}
	var lost []string
	for k, sig := range a {
		switch got, ok := b[k]; {
		case !ok:
			lost = append(lost, k+" was removed")
		case got != sig:
			lost = append(lost, fmt.Sprintf("%s changed from %s to %s", k, sig, got))
		}
	}
	sort.Strings(lost)
	if len(lost) > 0 {
		return fmt.Errorf("callers would break: %s", strings.Join(lost, "; "))
	}
	return nil
}

// goChecks builds, vets and tests the change in a temporary copy of its
// module, offline, then measures how much of the change the tests run.
func goChecks(ctx context.Context, root string, c Change, add func(string, error, string), skip func(string, string)) {
	t := c.Task
	mod := findModule(root, filepath.Join(root, filepath.FromSlash(t.Path)))
	if mod == "" {
		add("build", fmt.Errorf("no go.mod above %s: the change cannot be built", t.Path), "")
		return
	}
	if _, err := exec.LookPath("go"); err != nil {
		add("build", fmt.Errorf("the go command is not installed: the change cannot be built or tested"), "")
		return
	}
	tmp, err := os.MkdirTemp("", "rewrap-fix-")
	if err != nil {
		add("build", err, "")
		return
	}
	defer os.RemoveAll(tmp)
	work := filepath.Join(tmp, "m")
	if err := copyModule(mod, work); err != nil {
		add("build", fmt.Errorf("copying the module: %v", err), "")
		return
	}
	absRoot, _ := filepath.Abs(root)
	inMod := func(rel string) string {
		r, _ := filepath.Rel(mod, filepath.Join(absRoot, filepath.FromSlash(rel)))
		return r
	}
	for p, b := range mergeFiles(t.Path, c.After, c.NewFiles) {
		if err := os.WriteFile(filepath.Join(work, inMod(p)), b, 0o644); err != nil {
			add("build", err, "")
			return
		}
	}
	home := filepath.Join(tmp, "home")
	os.MkdirAll(home, 0o755)
	env := goEnv(home)
	run := func(args ...string) (string, error) {
		cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(cctx, "go", args...)
		cmd.Dir, cmd.Env = work, env
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := run("build", "./..."); err != nil { // binaries land in the temporary copy
		add("build", fmt.Errorf("go build: %s", firstLines(out, 6)), "")
		return
	}
	add("build", nil, "go build ./... in the module, offline")
	if out, err := run("vet", "./..."); err != nil {
		add("vet", fmt.Errorf("go vet: %s", firstLines(out, 6)), "")
		return
	}
	add("vet", nil, "go vet ./...")
	pkgDir := "./" + filepath.ToSlash(filepath.Dir(inMod(t.Path)))
	prof := filepath.Join(tmp, "cover.out")
	if out, err := run("test", "-count=1", "./..."); err != nil {
		add("tests", fmt.Errorf("go test: %s", firstLines(out, 10)), "")
		return
	}
	add("tests", nil, "go test ./...: the module's tests pass")
	if out, err := run("test", "-count=1", "-coverprofile="+prof, pkgDir); err != nil {
		add("coverage", fmt.Errorf("go test -cover: %s", firstLines(out, 6)), "")
		return
	}
	detail, err := coverage(prof, filepath.ToSlash(inMod(t.Path)), c.Before, c.After)
	add("coverage", err, detail)
}

type block struct{ l1, l2, n, count int }

// coverage requires every changed function to run in a test, and at least
// half of the changed statements. Error branches may stay unrun.
func coverage(prof, rel string, before, after []byte) (string, error) {
	f, err := os.Open(prof)
	if err != nil {
		return "", err
	}
	defer f.Close()
	blocks := map[string]block{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		i := strings.LastIndex(line, ".go:")
		if i < 0 || !strings.HasSuffix("/"+line[:i+3], "/"+rel) {
			continue
		}
		var l1, c1, l2, c2, n, count int
		if _, err := fmt.Sscanf(line[i+4:], "%d.%d,%d.%d %d %d", &l1, &c1, &l2, &c2, &n, &count); err != nil {
			continue
		}
		key := line[i+4 : strings.IndexByte(line[i+4:], ' ')+i+4]
		if b, ok := blocks[key]; !ok || count > b.count {
			blocks[key] = block{l1, l2, n, count}
		}
	}
	changed := map[int]bool{}
	for _, o := range diffOps(splitLines(string(before)), splitLines(string(after))) {
		if o.kind == '+' {
			changed[o.bi+1] = true
		}
	}
	if len(changed) == 0 {
		return "the change only removes lines", nil
	}
	hits := func(l1, l2 int) bool {
		for l := l1; l <= l2; l++ {
			if changed[l] {
				return true
			}
		}
		return false
	}
	var total, run int
	for _, b := range blocks {
		if hits(b.l1, b.l2) {
			total += b.n
			if b.count > 0 {
				run += b.n
			}
		}
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, rel, after, 0)
	if err != nil {
		return "", err
	}
	var unrun []string
	for _, d := range file.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Body == nil {
			continue
		}
		l1, l2 := fset.Position(fd.Pos()).Line, fset.Position(fd.End()).Line
		if !hits(l1, l2) {
			continue
		}
		ran, has := false, false
		for _, b := range blocks {
			if b.l1 >= l1 && b.l2 <= l2 {
				has = true
				ran = ran || b.count > 0
			}
		}
		if has && !ran {
			unrun = append(unrun, fd.Name.Name)
		}
	}
	sort.Strings(unrun)
	pct := 100
	if total > 0 {
		pct = 100 * run / total
	}
	detail := fmt.Sprintf("tests run %d%% of the changed statements and every changed function", pct)
	switch {
	case len(unrun) > 0:
		return "", fmt.Errorf("changed functions no test runs: %s; add a new _test.go file that calls them", strings.Join(unrun, ", "))
	case total > 0 && float64(run)/float64(total) < minChangedCoverage:
		return "", fmt.Errorf("tests run only %d%% of the changed statements (at least %d%% needed); add a new _test.go file", pct, int(100*minChangedCoverage))
	}
	return detail, nil
}

// requirementKept: a dependency fix raises a requirement. Deleting it
// clears the finding but leaves whatever version happens to be installed.
func requirementKept(p string, before, after []byte) error {
	base := strings.ToLower(path.Base(p))
	var re *regexp.Regexp
	switch {
	case base == "go.mod":
		re = regexp.MustCompile(`(?m)^go[ \t]+\d`)
	case base == "pom.xml" || strings.HasSuffix(base, ".pom") || strings.HasPrefix(base, "build.gradle") || base == "libs.versions.toml":
		re = regexp.MustCompile(`org\.bouncycastle`)
	case base == "package.json":
		re = regexp.MustCompile(`"engines"\s*:\s*\{[^}]*"node"\s*:\s*"[^"]+"`)
	case base == ".nvmrc" || base == ".node-version":
		re = regexp.MustCompile(`\S`)
	default:
		re = regexp.MustCompile(`(?m)^[^#\n]*\bcryptography\b`)
	}
	if re.Match(before) && !re.Match(after) {
		return fmt.Errorf("the requirement in %s is gone: raise it, do not delete it", p)
	}
	return nil
}
