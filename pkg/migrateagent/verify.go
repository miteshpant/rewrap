// SPDX-License-Identifier: FSL-1.1-ALv2

package migrateagent

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

// Verify checks a change to one file. It returns what was checked, and
// the problems: a change with any problem is never offered.
func Verify(ctx context.Context, root string, t Task, before, after []byte, noBuild bool) (checks, problems []string) {
	fail := func(f string, a ...any) { problems = append(problems, fmt.Sprintf(f, a...)) }
	if bytes.Equal(before, after) {
		fail("no change")
		return
	}
	if n := ChangedLines(before, after); n > maxChangedLines {
		fail("%d lines changed, more than %d: too large to review as one fix", n, maxChangedLines)
	}
	if strings.HasSuffix(t.Path, "_test.go") || strings.Contains(t.Path, "/testdata/") {
		fail("%s is a test: the agent never changes tests", t.Path)
	}

	// Re-scan: the finding is gone and the file has no new finding.
	if f := scan.Detect(t.Path, after, scan.Options{}); f != nil && (f.QuantumVulnerable || f.Risk >= algo.RiskMedium) {
		fail("Rewrap still reports %s: %s", f.Format, f.Detail)
	} else {
		checks = append(checks, "re-scan: the finding is gone and nothing new is reported in "+t.Path)
	}

	if strings.HasSuffix(t.Path, ".go") {
		if err := stdlibOnly(t.Path, after); err != nil {
			fail("%v", err)
		} else {
			checks = append(checks, "imports: standard library only")
		}
		if noBuild {
			return
		}
		mod := findModule(root, filepath.Join(root, filepath.FromSlash(t.Path)))
		if mod == "" {
			fail("no go.mod above %s: the change cannot be built", t.Path)
			return
		}
		if _, err := exec.LookPath("go"); err != nil {
			fail("the go command is not installed: the change cannot be built or tested")
			return
		}
		if msg, err := buildAndTest(ctx, root, mod, t.Path, after); err != nil {
			fail("%s", msg)
		} else {
			checks = append(checks, "go build and go test pass in the module, offline")
		}
	}
	if strings.EqualFold(filepath.Base(t.Path), "pom.xml") || strings.HasSuffix(t.Path, ".pom") {
		if err := wellFormedXML(after); err != nil {
			fail("pom.xml is no longer well-formed XML: %v", err)
		}
	}
	return
}

// stdlibOnly refuses imports outside the standard library, unsafe, and
// math/rand: a change may not bring in cryptography from elsewhere.
func stdlibOnly(path string, src []byte) error {
	f, err := parser.ParseFile(token.NewFileSet(), path, src, parser.ImportsOnly)
	if err != nil {
		return fmt.Errorf("%s does not parse: %v", path, err)
	}
	for _, im := range f.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		first := strings.SplitN(p, "/", 2)[0]
		switch {
		case strings.Contains(first, "."):
			return fmt.Errorf("%s imports %s: only the standard library is allowed", path, p)
		case p == "unsafe" || p == "C" || strings.HasPrefix(p, "crypto/internal") || p == "math/rand" || p == "math/rand/v2":
			return fmt.Errorf("%s imports %s", path, p)
		}
	}
	return nil
}

// buildAndTest copies the module to a temporary folder, puts the change
// in, and runs go build and go test there, offline and with a minimal
// environment. It runs the repository's own tests: code you chose to fix.
func buildAndTest(ctx context.Context, root, mod, rel string, after []byte) (string, error) {
	tmp, err := os.MkdirTemp("", "rewrap-fix-")
	if err != nil {
		return err.Error(), err
	}
	defer os.RemoveAll(tmp)
	work := filepath.Join(tmp, "m")
	if err := copyModule(mod, work); err != nil {
		return "copying the module: " + err.Error(), err
	}
	absRoot, _ := filepath.Abs(root)
	inMod, _ := filepath.Rel(mod, filepath.Join(absRoot, filepath.FromSlash(rel)))
	if err := os.WriteFile(filepath.Join(work, inMod), after, 0o644); err != nil {
		return err.Error(), err
	}
	env := goEnv(filepath.Join(tmp, "home"))
	os.MkdirAll(filepath.Join(tmp, "home"), 0o755)
	run := func(args ...string) (string, error) {
		c, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(c, "go", args...)
		cmd.Dir, cmd.Env = work, env
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := run("build", "./..."); err != nil { // binaries land in the temporary copy
		return "go build: " + firstLines(out, 6), err
	}
	if out, err := run("vet", "./..."); err != nil {
		return "go vet: " + firstLines(out, 6), err
	}
	if out, err := run("test", "-count=1", "./..."); err != nil {
		return "go test: " + firstLines(out, 10), err
	}
	return "", nil
}

// copyModule copies regular files, skipping .git, nested modules and
// anything over limits.
func copyModule(from, to string) error {
	files, size := 0, int64(0)
	return filepath.WalkDir(from, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, p)
		if d.IsDir() {
			if rel != "." && (d.Name() == ".git" || d.Name() == "node_modules") {
				return filepath.SkipDir
			}
			if rel != "." {
				if _, err := os.Lstat(filepath.Join(p, "go.mod")); err == nil {
					return filepath.SkipDir // another module
				}
			}
			return os.MkdirAll(filepath.Join(to, rel), 0o755)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		files++
		size += fi.Size()
		if files > 20000 || size > 500<<20 {
			return fmt.Errorf("the module is larger than the agent copies (20,000 files, 500 MB)")
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(to, rel), b, 0o644)
	})
}

func firstLines(s string, n int) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	if len(l) > n {
		l = l[:n]
	}
	return strings.Join(l, " | ")
}

func wellFormedXML(b []byte) error {
	d := xml.NewDecoder(bytes.NewReader(b))
	for {
		if _, err := d.Token(); err == io.EOF {
			return nil
		} else if err != nil {
			return err
		}
	}
}
