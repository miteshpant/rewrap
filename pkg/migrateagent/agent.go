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
	"os"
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
	Status      string   `json:"status"`
	By          string   `json:"by,omitempty"` // "rules" or "model:<name>"
	Attempts    int      `json:"attempts,omitempty"`
	Explanation string   `json:"explanation,omitempty"`
	Checks      []string `json:"checks,omitempty"` // what was verified
	Problems    []string `json:"problems,omitempty"`
	Diff        string   `json:"diff,omitempty"`
	Redacted    int      `json:"redacted,omitempty"` // secrets withheld from the model
	After       []byte   `json:"-"`
	Seconds     float64  `json:"seconds"`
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
		o.Log("%s: %s %s", t.Path, r.Status, r.By)
		out = append(out, r)
	}
	return out
}

// safeFile reads a regular file under root, refusing symlinks and paths
// that leave it.
func safeFile(root, rel string) (string, []byte, error) {
	if filepath.IsAbs(rel) || strings.Contains("/"+filepath.ToSlash(rel)+"/", "/../") {
		return "", nil, fmt.Errorf("%s: outside the repository", rel)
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

	// Rules first.
	e, err := fix.Rules(t.Path, before)
	switch {
	case err == nil:
		checks, problems := Verify(ctx, root, t, before, e.After, o.NoBuild)
		r.By, r.Explanation = "rules", e.Summary
		if len(problems) == 0 {
			r.Status, r.Checks, r.After, r.Diff = Fixed, checks, e.After, UnifiedDiff(t.Path, before, e.After)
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
		explanation, code, perr := parseAnswer(answer)
		var problems []string
		var after []byte
		if perr != nil {
			problems = []string{perr.Error()}
		} else if restored, err := red.Restore(redactedFile, code); err != nil {
			problems = []string{err.Error()}
		} else {
			after = []byte(restored)
			var checks []string
			checks, problems = Verify(ctx, root, t, before, after, o.NoBuild)
			if len(problems) == 0 {
				r.Status, r.Explanation, r.Checks, r.After = Fixed, explanation, checks, after
				r.Diff = UnifiedDiff(t.Path, before, after)
				return r
			}
		}
		r.Problems = append(r.Problems, fmt.Sprintf("attempt %d: %s", attempt, strings.Join(problems, "; ")))
		// Feedback, redacted like everything else the model sees.
		msgs = append(msgs, Message{Role: "assistant", Content: answer},
			Message{Role: "user", Content: red.Redact("Rewrap's checks refused that change:\n- " + strings.Join(problems, "\n- ") +
				"\n\nFix these problems and answer again in the same format, with the complete file.")})
	}
	r.Status = NeedPerson
	return r
}

var fence = regexp.MustCompile("(?s)```[a-zA-Z0-9_+.-]*[ \t]*\n(.*?)\n?```")

// parseAnswer splits an answer into its explanation and the file, which
// must be the only fenced block.
func parseAnswer(a string) (string, string, error) {
	m := fence.FindAllStringSubmatchIndex(a, -1)
	switch len(m) {
	case 0:
		return "", "", errors.New("the answer has no fenced code block with the file")
	case 1:
	default:
		return "", "", fmt.Errorf("the answer has %d code blocks; give exactly one, the complete file", len(m))
	}
	code := a[m[0][2]:m[0][3]]
	if !strings.HasSuffix(code, "\n") {
		code += "\n"
	}
	expl := strings.TrimSpace(a[:m[0][0]] + a[m[0][1]:])
	if len(expl) > 2000 {
		expl = expl[:2000] + "…"
	}
	return expl, code, nil
}

// related returns other files that help the model: in Go, the package's
// other files (tests included, read-only) and go.mod.
func related(root, rel string) []string {
	if !strings.HasSuffix(rel, ".go") {
		return nil
	}
	dir := filepath.Dir(filepath.Join(root, filepath.FromSlash(rel)))
	var out []string
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".go") {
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
