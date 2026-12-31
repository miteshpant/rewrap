// SPDX-License-Identifier: FSL-1.1-ALv2

// Package migrateagent fixes post-quantum findings in a repository: rules
// first (pkg/fix), a model second, and every change checked by Rewrap
// before it is offered. It never commits or merges: its output is a
// verified change for a person to review. docs/migration-agent.md.
package migrateagent

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/fix"
	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/pkg/store"
)

// Status of a task.
const (
	Fixed      = "fixed"        // a verified change
	NeedPerson = "needs person" // no rule, no model, or the model could not make a verified change
	Failed     = "failed"       // an error stopped the task
	// Unverified: a model's change passed every check that could run, but
	// its tests did not run (no sandbox, no runner, no test). It is shown,
	// never written or opened without AllowUnverified.
	Unverified = "unverified"
)

// Task is one finding to fix.
type Task struct {
	Path    string `json:"path"` // relative to the repository, with /
	Line    int    `json:"line,omitempty"`
	Format  string `json:"format"`
	Detail  string `json:"detail"`
	Risk    string `json:"risk"`
	Advice  string `json:"advice,omitempty"`
	finding scan.Finding
}

// Result is what happened to a task.
type Result struct {
	Task
	Status      string            `json:"status"`
	By          string            `json:"by,omitempty"` // "rules" or "model:<name>"
	Attempts    int               `json:"attempts,omitempty"`
	Explanation string            `json:"explanation,omitempty"`
	Checks      []Check           `json:"checks,omitempty"` // the gate's checks on the offered change
	NewTests    []string          `json:"new_tests,omitempty"`
	Problems    []string          `json:"problems,omitempty"`
	Diff        string            `json:"diff,omitempty"`
	Redacted    int               `json:"redacted,omitempty"` // secrets withheld from the model
	Before      []byte            `json:"-"`                  // the file as read: --write replaces it only if unchanged
	After       []byte            `json:"-"`
	NewFiles    map[string][]byte `json:"-"` // new test files, written with After
	Seconds     float64           `json:"seconds"`
}

// Options control a run.
type Options struct {
	Model    Model // nil: rules only
	Attempts int   // model attempts per task (default 3)
	// Only limits the run to these paths (relative, with /).
	Only []string
	// Verify runs builds and tests; false skips them (tests of the agent).
	NoBuild bool
	Log     func(format string, args ...any)
	// AllowUnsandboxed runs a model's tests where no sandbox exists.
	AllowUnsandboxed bool
}

// Limits on what is read and sent.
const (
	maxFileBytes    = 64 << 10
	maxContextBytes = 96 << 10
	maxChangedLines = 300
)

// fixable are the findings the agent works on.
var fixable = map[string]bool{scan.FormatTLSConfig: true, scan.FormatSSHConfig: true, scan.FormatManifest: true, scan.FormatCode: true}

// Tasks scans a repository and returns its fixable findings.
func Tasks(ctx context.Context, root string) ([]Task, error) {
	st, err := store.OpenFS(root)
	if err != nil {
		return nil, err
	}
	res, err := scan.Run(ctx, st, scan.RunOptions{})
	if err != nil {
		return nil, err
	}
	var out []Task
	for _, f := range res.Findings {
		if !fixable[f.Format] || (!f.QuantumVulnerable && f.Risk < algo.RiskMedium) {
			continue
		}
		rel := relPath(root, f.Location)
		if rel == "" {
			continue
		}
		out = append(out, Task{Path: rel, Line: f.Line, Format: f.Format, Detail: f.Detail, Risk: f.Risk.String(), Advice: f.Advice, finding: f})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

var lineSuffix = regexp.MustCompile(`:\d+$`)

func relPath(root, loc string) string {
	if strings.Contains(loc, "!") {
		return "" // inside an archive: not a file to edit
	}
	loc = lineSuffix.ReplaceAllString(loc, "")
	absRoot, _ := filepath.Abs(root)
	abs, _ := filepath.Abs(loc)
	rel, err := filepath.Rel(absRoot, abs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return ""
	}
	return filepath.ToSlash(rel)
}

// Run fixes every task it can. It reads root and changes nothing there:
// results carry the verified new contents (Result.After) and a diff.
func Run(ctx context.Context, root string, tasks []Task, o Options) []Result {
	if o.Attempts <= 0 {
		o.Attempts = 3
	}
	if o.Log == nil {
		o.Log = func(string, ...any) {}
	}
	only := map[string]bool{}
	for _, p := range o.Only {
		only[filepath.ToSlash(filepath.Clean(p))] = true
	}
	var out []Result
	for _, t := range tasks {
		if len(only) > 0 && !only[t.Path] {
			continue
		}
		start := time.Now()
		r := runTask(ctx, root, t, o)
		r.Seconds = time.Since(start).Seconds()
		o.Log("%s", progressLine(t.Path, r))
		out = append(out, r)
	}
	return out
}

// SafeParents refuses a path under root that could lead outside it: an
// absolute path, "..", or a folder on the way that is a symbolic link or
// not a folder. Folders that do not exist yet are fine (nothing creates
// them). The file itself is not checked: callers check it.
func SafeParents(root, rel string) error {
	slash := filepath.ToSlash(rel)
	if filepath.IsAbs(rel) || strings.HasPrefix(slash, "/") || strings.Contains("/"+slash+"/", "/../") {
		return fmt.Errorf("%s: outside the repository", rel)
	}
	parts := strings.Split(path.Clean(slash), "/")
	cur := root
	for _, part := range parts[:len(parts)-1] {
		if part == "." || part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir() {
			return fmt.Errorf("%s: %s is a link or not a folder (links are not followed)", rel, filepath.ToSlash(strings.TrimPrefix(cur, root+string(filepath.Separator))))
		}
	}
	return nil
}

// safeFile reads a regular file under root, refusing symlinks (the file's
// or a folder's on the way) and paths that leave it.
func safeFile(root, rel string) (string, []byte, error) {
	if err := SafeParents(root, rel); err != nil {
		return "", nil, err
	}
	p := filepath.Join(root, filepath.FromSlash(rel))
	fi, err := os.Lstat(p)
	if err != nil {
		return "", nil, err
	}
	if !fi.Mode().IsRegular() {
		return "", nil, fmt.Errorf("%s: not a regular file (links are not followed)", rel)
	}
	if fi.Size() > maxFileBytes {
		return "", nil, fmt.Errorf("%s: %d bytes, more than the %d the agent edits", rel, fi.Size(), maxFileBytes)
	}
	b, err := os.ReadFile(p)
	return p, b, err
}

func runTask(ctx context.Context, root string, t Task, o Options) Result {
	r := Result{Task: t}
	_, before, err := safeFile(root, t.Path)
	if err != nil {
		r.Status, r.Problems = Failed, []string{err.Error()}
		return r
	}
	r.Before = before

	// Rules first.
	e, err := fix.Rules(t.Path, before)
	switch {
	case err == nil:
		checks := Gate(ctx, root, Change{Task: t, Before: before, After: e.After}, o.NoBuild)
		problems := failures(checks)
		r.By, r.Explanation = "rules", e.Summary
		if len(problems) == 0 {
			r.Status, r.Checks, r.After, r.Diff = Fixed, checks, e.After, UnifiedDiff(t.Path, before, e.After)
			if note := prerequisite(t, checks); note != "" {
				r.Explanation += " " + note
			}
			return r
		}
		r.Problems = append(r.Problems, "rules: "+strings.Join(problems, "; "))
	case !errors.Is(err, fix.ErrNoRule):
		r.Problems = append(r.Problems, "rules: "+err.Error())
	}

	if o.Model == nil {
		r.Status = NeedPerson
		if len(r.Problems) == 0 {
			r.Problems = []string{"no rule covers this finding; a model (--model) or a person can fix it"}
		}
		return r
	}
	return modelLoop(ctx, root, t, before, o, r)
}

func modelLoop(ctx context.Context, root string, t Task, before []byte, o Options, r Result) Result {
	red := NewRedactor()
	prompt, redactedFile, err := buildPrompt(root, t, before, red)
	if err != nil {
		r.Status, r.Problems = Failed, append(r.Problems, err.Error())
		return r
	}
	r.By, r.Redacted = "model:"+o.Model.Name(), red.Count()
	msgs := []Message{{Role: "user", Content: prompt}}
	for attempt := 1; attempt <= o.Attempts; attempt++ {
		r.Attempts = attempt
		answer, err := o.Model.Complete(ctx, systemPrompt, msgs)
		if err != nil {
			r.Status, r.Problems = Failed, append(r.Problems, err.Error())
			return r
		}
		explanation, code, tests, perr := parseAnswer(t.Path, answer)
		var problems []string
		if perr != nil {
			problems = []string{perr.Error()}
		} else if restored, err := red.Restore(redactedFile, code); err != nil {
			problems = []string{err.Error()}
		} else {
			newFiles := map[string][]byte{}
			for p, b := range tests {
				// A new test was never redacted: it may hold no placeholder.
				if _, err := red.Restore("", b); err != nil {
					problems = append(problems, p+": "+err.Error())
				}
				newFiles[p] = []byte(b)
			}
			if len(problems) == 0 {
				after := []byte(restored)
				checks := Gate(ctx, root, Change{Task: t, Before: before, After: after, NewFiles: newFiles, FromModel: true, AllowUnsandboxed: o.AllowUnsandboxed}, o.NoBuild)
				if problems = failures(checks); len(problems) == 0 {
					r.Status, r.Explanation, r.Checks, r.After = Fixed, PlainText(explanation), checks, after
					if !behaviourProved(checks) {
						r.Status = Unverified
					}
					r.Diff = UnifiedDiff(t.Path, before, after)
					if len(newFiles) > 0 {
						r.NewFiles = newFiles
					}
					for _, p := range sortedKeys(newFiles) {
						r.NewTests = append(r.NewTests, p)
						r.Diff += UnifiedDiff(p, nil, newFiles[p])
					}
					return r
				}
			}
		}
		r.Problems = append(r.Problems, fmt.Sprintf("attempt %d: %s", attempt, strings.Join(problems, "; ")))
		// Feedback, redacted like everything else the model sees.
		msgs = append(msgs, Message{Role: "assistant", Content: answer},
			Message{Role: "user", Content: red.Redact("Rewrap's checks refused that change:\n- " + strings.Join(problems, "\n- ") +
				"\n\nFix these problems and answer again in the same format: the complete file, and any new test file.")})
	}
	r.Status = NeedPerson
	return r
}

var fence = regexp.MustCompile("(?s)```[a-zA-Z0-9_+.-]*[ \t]*\n(.*?)\n?```")

// A new test's first line names it: "// file: x_test.go" (Go, JS, TS,
// Java) or "# file: tests/test_x.py" (Python), relative to the changed
// file's folder.
var reTestFile = regexp.MustCompile(`^(?://|#)\s*file:\s*([A-Za-z0-9_][A-Za-z0-9_./-]*)\s*\n`)

// parseAnswer splits an answer into its explanation, the changed file
// (the first fenced block) and new test files (further blocks that start
// with "// file: name_test.go", next to the changed file).
func parseAnswer(changed, a string) (string, string, map[string]string, error) {
	m := fence.FindAllStringSubmatchIndex(a, -1)
	if len(m) == 0 {
		return "", "", nil, errors.New("the answer has no fenced code block with the file")
	}
	if len(m) > 3 {
		return "", "", nil, fmt.Errorf("the answer has %d code blocks: give the file and at most two new test files", len(m))
	}
	block := func(i int) string {
		s := a[m[i][2]:m[i][3]]
		if !strings.HasSuffix(s, "\n") {
			s += "\n"
		}
		return s
	}
	code := block(0)
	tests := map[string]string{}
	expl := a[:m[0][0]]
	for i := 1; i < len(m); i++ {
		b := block(i)
		fm := reTestFile.FindStringSubmatch(b)
		if fm == nil {
			return "", "", nil, fmt.Errorf("code block %d is not a new test: start it with a line \"// file: name_test.go\" (\"# file: test_name.py\" in Python), or give only the complete file", i+1)
		}
		if strings.Contains(fm[1], "..") {
			return "", "", nil, fmt.Errorf("code block %d: a new test's name may not leave the folder", i+1)
		}
		tests[path.Join(path.Dir(changed), fm[1])] = b
		expl += a[m[i-1][1]:m[i][0]]
	}
	expl = strings.TrimSpace(expl + a[m[len(m)-1][1]:])
	if len(expl) > 2000 {
		expl = expl[:2000] + "…"
	}
	return expl, code, tests, nil
}

func failures(checks []Check) []string {
	var out []string
	for _, c := range checks {
		if c.Status == Failure {
			out = append(out, c.Name+": "+c.Detail)
		}
	}
	return out
}

func sortedKeys(m map[string][]byte) []string {
	var k []string
	for p := range m {
		k = append(k, p)
	}
	sort.Strings(k)
	return k
}

// related returns other files that help the model: in Go, the package's
// other files (tests included, read-only) and go.mod.
func related(root, rel string) []string {
	lang := language(rel)
	if lang == "" {
		return nil
	}
	dir := filepath.Dir(filepath.Join(root, filepath.FromSlash(rel)))
	var out []string
	if lang != "go" {
		// The project's dependency file says which libraries it may use.
		for _, m := range []string{"requirements.txt", "pyproject.toml", "package.json", "pom.xml", "build.gradle", "build.gradle.kts"} {
			if fi, err := os.Lstat(filepath.Join(root, m)); err == nil && fi.Mode().IsRegular() {
				out = append(out, m)
			}
		}
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if e.Type().IsRegular() && language(e.Name()) == lang {
			r, _ := filepath.Rel(root, filepath.Join(dir, e.Name()))
			if r = filepath.ToSlash(r); r != rel {
				out = append(out, r)
			}
		}
	}
	if mod := findModule(root, filepath.Join(root, filepath.FromSlash(rel))); mod != "" {
		r, _ := filepath.Rel(root, filepath.Join(mod, "go.mod"))
		out = append(out, filepath.ToSlash(r))
	}
	return out
}

// findModule walks up from a file to the nearest go.mod, not above root.
func findModule(root, file string) string {
	absRoot, _ := filepath.Abs(root)
	d, _ := filepath.Abs(filepath.Dir(file))
	for {
		if fi, err := os.Lstat(filepath.Join(d, "go.mod")); err == nil && fi.Mode().IsRegular() {
			return d
		}
		if d == absRoot || len(d) <= len(absRoot) {
			return ""
		}
		d = filepath.Dir(d)
	}
}

// behaviourProved: the change's tests ran and passed (and, for Go, its
// coverage was measured). Without that a model's change is unverified.
func behaviourProved(checks []Check) bool {
	ok := map[string]string{}
	for _, c := range checks {
		ok[c.Name] = c.Status
	}
	if ok["tests"] != Passed {
		return false
	}
	if _, isGo := ok["build"]; isGo && ok["coverage"] != Passed {
		return false
	}
	return true
}

// prerequisite says what a server configuration change needs underneath,
// when the platform's own check could not run here to prove it.
func prerequisite(t Task, checks []Check) string {
	if t.Format != scan.FormatTLSConfig && t.Format != scan.FormatSSHConfig {
		return ""
	}
	for _, c := range checks {
		if c.Name == "validator" && c.Status == Passed {
			return ""
		}
	}
	if t.Format == scan.FormatSSHConfig {
		return "Before deploying: the server needs OpenSSH 9.9 or later for mlkem768x25519-sha256; this was not checked here."
	}
	return "Before deploying: the server must be built with OpenSSL 3.5 or later (or BoringSSL or AWS-LC with ML-KEM), or it will refuse the setting; this was not checked here."
}

// progressLine is one task's progress line: "bastion/sshd_config: fixed
// (by rules)", not "fixed rules" (TR-24).
func progressLine(path string, r Result) string {
	if r.By == "" {
		return path + ": " + r.Status
	}
	return path + ": " + r.Status + " (by " + r.By + ")"
}
