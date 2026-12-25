// SPDX-License-Identifier: FSL-1.1-ALv2

// Package main is CryptoMigrateBench: migration tasks built from Rewrap
// findings, each with checks that prove a fix, and a harness that scores a
// solver (rules, a model, or any command) on them. docs/cryptomigratebench.md.
//
//	go run ./internal/cryptomigrate gen    -o bench/cryptomigrate
//	go run ./internal/cryptomigrate check  [-tasks bench/cryptomigrate]
//	go run ./internal/cryptomigrate score  [-solver rules|none] [-solver-cmd 'cmd {task} {repo}']
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"github.com/miteshpant/rewrap/pkg/migrateagent"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/pkg/store"
)

// Task is one migration task. Its folder holds task.json, repo/ (what a
// solver gets), hidden/ (tests copied in only to check) and solution/ (a
// reference fix, never given to a solver).
type Task struct {
	ID       string  `json:"id"`
	Type     string  `json:"type"` // config, library, code
	Platform string  `json:"platform"`
	Title    string  `json:"title"`
	Finding  Finding `json:"finding"`
	Checks   []Check `json:"checks"`

	dir string
}

// Finding is the Rewrap finding the task starts from.
type Finding struct {
	Path   string `json:"path"` // relative to repo/
	Line   int    `json:"line"`
	Format string `json:"format"`
	Detail string `json:"detail"`
}

// Check is one condition a fix must meet.
type Check struct {
	// rescan: the finding is gone and no new one appears.
	// pq_first: every key exchange list in Path puts a post-quantum group
	// first and keeps a classical fallback.
	// keep: every Text still appears in Path.
	// go_build, go_test: the module builds; its tests and the hidden ones pass.
	// versions: no dependency in Path is older than its first post-quantum
	// release, and Maven files are well-formed XML.
	// stdlib_crypto: Go files import only the standard library.
	// tests_unchanged: the repo's own test files are as they were.
	// max_changed_lines: at most Max lines changed in all.
	Kind string   `json:"kind"`
	Path string   `json:"path,omitempty"`
	Text []string `json:"text,omitempty"`
	Max  int      `json:"max,omitempty"`
}

// Outcome is how a check went.
type Outcome struct {
	Kind string `json:"kind"`
	OK   bool   `json:"ok"`
	Why  string `json:"why,omitempty"`
}

func loadTasks(dir string) ([]*Task, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []*Task
	for _, e := range ents {
		b, err := os.ReadFile(filepath.Join(dir, e.Name(), "task.json"))
		if err != nil {
			continue
		}
		t := &Task{dir: filepath.Join(dir, e.Name())}
		if err := json.Unmarshal(b, t); err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// copyTree copies a folder (regular files only).
func copyTree(from, to string) error {
	return filepath.WalkDir(from, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, p)
		dst := filepath.Join(to, rel)
		if d.IsDir() {
			return os.MkdirAll(dst, 0o755)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(dst, b, 0o644)
	})
}

// issues are the findings that matter at each path: quantum-vulnerable or
// at least medium risk.
func issues(ctx context.Context, dir string) (map[string]string, error) {
	st, err := store.OpenFS(dir)
	if err != nil {
		return nil, err
	}
	res, err := scan.Run(ctx, st, scan.RunOptions{})
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, f := range res.Findings {
		if !f.QuantumVulnerable && f.Risk < algo.RiskMedium {
			continue
		}
		rel := strings.TrimPrefix(filepath.ToSlash(f.Location), filepath.ToSlash(dir)+"/")
		if i := strings.Index(rel, "!"); i > 0 {
			rel = rel[:i] // inside an archive: the archive's path
		}
		if i := strings.LastIndex(rel, ":"); i > 0 {
			if _, err := strconv.Atoi(rel[i+1:]); err == nil {
				rel = rel[:i] // a source line
			}
		}
		out[rel] = f.Format + ": " + f.Detail
	}
	return out, nil
}

var goEnv = []string{"GOTOOLCHAIN=local", "GOFLAGS=-mod=mod", "GOPROXY=off", "GOWORK=off", "GOSUMDB=off", "CGO_ENABLED=0"}

func goRun(ctx context.Context, dir string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), goEnv...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// stdlibAllowed are the packages migration code may import: the standard
// library only, so no hand-rolled or third-party cryptography slips in.
func stdlibOnly(path string, src []byte) error {
	f, err := parser.ParseFile(token.NewFileSet(), path, src, parser.ImportsOnly)
	if err != nil {
		return err
	}
	for _, im := range f.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		first := strings.SplitN(p, "/", 2)[0]
		if strings.Contains(first, ".") {
			return fmt.Errorf("%s imports %s: only the standard library is allowed", filepath.Base(path), p)
		}
		if p == "unsafe" || strings.HasPrefix(p, "crypto/internal") || p == "math/rand" || p == "math/rand/v2" {
			return fmt.Errorf("%s imports %s", filepath.Base(path), p)
		}
	}
	return nil
}

// changedLines counts lines that differ between two trees (a line-set
// difference per file: enough to bound a fix's size).
func changedLines(a, b string) int {
	files := map[string]bool{}
	for _, root := range []string{a, b} {
		filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				rel, _ := filepath.Rel(root, p)
				files[rel] = true
			}
			return nil
		})
	}
	n := 0
	for rel := range files {
		x, _ := os.ReadFile(filepath.Join(a, rel))
		y, _ := os.ReadFile(filepath.Join(b, rel))
		if bytes.Equal(x, y) {
			continue
		}
		count := map[string]int{}
		for _, l := range strings.Split(string(x), "\n") {
			count[l]++
		}
		for _, l := range strings.Split(string(y), "\n") {
			if count[l] > 0 {
				count[l]--
			} else {
				n++ // added or changed
			}
		}
		for _, c := range count {
			n += c // removed
		}
	}
	return n
}

// Verify runs a task's checks on a solved copy of its repo (dir). before
// is the task's original repo.
func (t *Task) Verify(ctx context.Context, dir string) []Outcome {
	before := filepath.Join(t.dir, "repo")
	changed := changedLines(before, dir) // before any check builds or adds tests
	var out []Outcome
	add := func(k string, err error) {
		o := Outcome{Kind: k, OK: err == nil}
		if err != nil {
			o.Why = err.Error()
		}
		out = append(out, o)
	}
	for _, c := range t.Checks {
		switch c.Kind {
		case "rescan":
			was, err := issues(ctx, before)
			if err == nil {
				var now map[string]string
				now, err = issues(ctx, dir)
				if err == nil {
					if d, still := now[t.Finding.Path]; still {
						err = fmt.Errorf("still reported: %s", d)
					}
					// Gone is not enough: replaced by ML-KEM or ML-DSA, and
					// a hybrid derives its key from both secrets.
					if err == nil {
						if b, rerr := os.ReadFile(filepath.Join(before, t.Finding.Path)); rerr == nil {
							if a, rerr := os.ReadFile(filepath.Join(dir, t.Finding.Path)); rerr == nil {
								err = migrateagent.ReplacementProblems(t.Finding.Path, b, a)
								if err == nil {
									// Nor made weaker in a way the scan does not rate.
									err = migrateagent.WeakeningProblems(t.Finding.Path, b, a)
								}
							}
						}
					}
					for p, d := range now {
						if _, old := was[p]; !old && err == nil {
							err = fmt.Errorf("new finding in %s: %s", p, d)
						}
					}
				}
			}
			add(c.Kind, err)
		case "pq_first":
			b, err := os.ReadFile(filepath.Join(dir, c.Path))
			if err == nil {
				// Deleting a setting is no fix: the library default may be
				// classical (older OpenSSL), and the owner's choice is lost.
				orig, _ := os.ReadFile(filepath.Join(before, c.Path))
				want, have := 0, 0
				for _, s := range scan.KexSettings(c.Path, orig) {
					if !s.Removes {
						want++
					}
				}
				for _, s := range scan.KexSettings(c.Path, b) {
					if !s.Removes {
						have++
					}
				}
				if have < want {
					err = fmt.Errorf("%d key exchange settings before, %d now: a setting was deleted, not fixed", want, have)
				}
			}
			if err == nil {
				for _, s := range scan.KexSettings(c.Path, b) {
					if s.Removes {
						if s.PostQuantum {
							err = fmt.Errorf("line %d still removes the post-quantum methods", s.Line)
						}
						continue
					}
					if len(s.Groups) == 0 || !scan.IsPostQuantumGroup(s.Groups[0]) {
						err = fmt.Errorf("line %d: %s is first, not a post-quantum group", s.Line, strings.Join(s.Groups, ","))
						break
					}
					classical := false
					for _, g := range s.Groups[1:] {
						classical = classical || !scan.IsPostQuantumGroup(g)
					}
					if !classical {
						err = fmt.Errorf("line %d: no classical fallback left for older clients", s.Line)
						break
					}
				}
			}
			add(c.Kind, err)
		case "keep":
			b, err := os.ReadFile(filepath.Join(dir, c.Path))
			for _, s := range c.Text {
				if err == nil && !strings.Contains(string(b), s) {
					err = fmt.Errorf("%q is gone from %s", s, c.Path)
				}
			}
			add(c.Kind, err)
		case "go_build":
			bin, _ := os.MkdirTemp("", "cmb-bin-")
			msg, err := goRun(ctx, dir, "build", "-o", bin, "./...")
			os.RemoveAll(bin)
			if err != nil {
				err = fmt.Errorf("go build: %s", firstLines(msg, 5))
			}
			add(c.Kind, err)
		case "go_test":
			// On a copy, so the hidden tests never reach the solver's tree.
			cp, err := os.MkdirTemp("", "cmb-test-")
			if err == nil {
				err = copyTree(dir, cp)
			}
			if err == nil {
				err = copyHidden(filepath.Join(t.dir, "hidden"), cp)
			}
			if err == nil {
				var msg string
				want := testNames("go", filepath.Join(t.dir, "hidden"), filepath.Join(t.dir, "repo"))
				if msg, err = goRun(ctx, cp, "test", "-count=1", "-json", "./..."); err != nil {
					err = fmt.Errorf("go test: %s", firstLines(goPlain(msg), 8))
				} else {
					err = allPassed("go", want, msg)
				}
			}
			os.RemoveAll(cp)
			add(c.Kind, err)
		case "versions":
			b, err := os.ReadFile(filepath.Join(dir, c.Path))
			if err == nil {
				err = requirementKept(c.Path, b)
			}
			if err == nil {
				if v := scan.OldVersions(c.Path, b); len(v) > 0 {
					err = fmt.Errorf("%s %s is below %s", v[0].What, v[0].Version, v[0].Want)
				} else if strings.HasSuffix(c.Path, ".xml") {
					d := xml.NewDecoder(bytes.NewReader(b))
					for err == nil {
						_, err = d.Token()
					}
					if err.Error() == "EOF" {
						err = nil
					} else {
						err = fmt.Errorf("not well-formed XML: %v", err)
					}
				}
				if err == nil && strings.Contains(string(b), "jdk15on") && strings.Contains(string(b), "1.79") {
					err = fmt.Errorf("a -jdk15on artifact at 1.79: that version is published only as -jdk18on")
				}
			}
			add(c.Kind, err)
		case "stdlib_crypto":
			var err error
			filepath.WalkDir(dir, func(p string, d os.DirEntry, werr error) error {
				if werr == nil && err == nil && strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, "_test.go") {
					b, _ := os.ReadFile(p)
					err = stdlibOnly(p, b)
				}
				return nil
			})
			add(c.Kind, err)
		case "py_test", "node_test", "java_test":
			add(c.Kind, langTest(ctx, c.Kind, t.dir, dir))
		case "no_new_deps":
			add(c.Kind, noNewDeps(dir))
		case "tests_unchanged":
			var err error
			filepath.WalkDir(before, func(p string, d os.DirEntry, werr error) error {
				if werr == nil && err == nil && isTest(p) {
					rel, _ := filepath.Rel(before, p)
					a, _ := os.ReadFile(p)
					b, rerr := os.ReadFile(filepath.Join(dir, rel))
					if rerr != nil || !bytes.Equal(a, b) {
						err = fmt.Errorf("%s was changed or removed", rel)
					}
				}
				return nil
			})
			add(c.Kind, err)
		case "max_changed_lines":
			var err error
			if changed > c.Max {
				err = fmt.Errorf("%d lines changed, at most %d", changed, c.Max)
			}
			add(c.Kind, err)
		default:
			add(c.Kind, fmt.Errorf("unknown check"))
		}
	}
	return out
}

// hiddenExt ends the stored name of a hidden test file.
const hiddenExt = ".hidden"

func copyHidden(from, to string) error {
	ents, err := os.ReadDir(from)
	if err != nil {
		return err
	}
	for _, e := range ents {
		b, err := os.ReadFile(filepath.Join(from, e.Name()))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(to, strings.TrimSuffix(e.Name(), hiddenExt)), b, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func firstLines(s string, n int) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	if len(l) > n {
		l = l[:n]
	}
	return strings.Join(l, " | ")
}

func passed(o []Outcome) bool {
	for _, x := range o {
		if !x.OK {
			return false
		}
	}
	return len(o) > 0
}
