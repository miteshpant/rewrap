package misuse

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/store"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

// FormatMisuse is the finding format for misuse findings in Go;
// FormatMisusePython and FormatMisuseJava for the others.
const (
	FormatMisuse       = "Crypto misuse (Go)"
	FormatMisusePython = "Crypto misuse (Python)"
	FormatMisuseJava   = "Crypto misuse (Java)"
)

// Options tune a directory check.
type Options struct {
	IncludeTests bool // also check _test.go files (often intentionally insecure)
}

var skipDirs = map[string]bool{"vendor": true, "testdata": true, "node_modules": true, ".git": true, "venv": true, ".venv": true, "site-packages": true, "__pycache__": true, "build": true, "target": true}

// CheckDir analyzes every Go file under root and returns a scan result
// (one finding per misuse, with line numbers, for SARIF and reports).
func CheckDir(ctx context.Context, root string, o Options) (*scan.Result, error) {
	res := &scan.Result{Tool: "rewrap misuse", Version: scan.ToolVersion, Source: root, Started: time.Now().UTC(),
		Summary: scan.Summary{ByRisk: map[string]int{}, ByFormat: map[string]int{}, ByMigrate: map[string]int{}}}
	err := walkSources(ctx, root, o, func(msg string) { res.AddError(msg) }, func(p, lang string, src []byte) error {
		res.Summary.Objects++
		var fs []Finding
		switch lang {
		case "go":
			var err error
			fs, err = CheckFile(p, src)
			if err != nil {
				res.AddError(err.Error())
				return nil
			}
		case "python":
			fs = CheckPython(p, src)
		case "java":
			fs = CheckJava(p, src)
		}
		for _, f := range fs {
			res.Add(ToFinding(f), algo.RiskNone)
		}
		return nil
	})
	res.Finish()
	return res, err
}

// walkSources calls fn with every source file CheckDir checks: regular
// files only (a symbolic link is never followed, so nothing outside root is
// read or written), not in vendored, hidden or build directories, and not
// test code unless o.IncludeTests.
func walkSources(ctx context.Context, root string, o Options, onErr func(string), fn func(p, lang string, src []byte) error) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			onErr(err.Error())
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.IsDir() {
			if p != root && (skipDirs[d.Name()] || strings.HasPrefix(d.Name(), ".") || (!o.IncludeTests && testHelper(p))) {
				return filepath.SkipDir
			}
			return nil
		}
		lang := sourceLang(p)
		if lang == "" || (!o.IncludeTests && testFile(p)) || !d.Type().IsRegular() {
			return nil // symlinks, FIFOs and devices are never read
		}
		src, err := readLimited(p, maxSource)
		if err != nil {
			onErr(err.Error())
			return nil
		}
		return fn(p, lang, src)
	})
}

// FixDir applies Fix to the Go files CheckDir checks under root, calling
// fixed for each finding it rewrites, and returns how many it rewrote.
// Like CheckDir it leaves out vendored, hidden and build directories, test
// code unless o.IncludeTests, generated files ("Code generated ... DO NOT
// EDIT.") and symbolic links: it edits only the project's own files under
// root. Each file is replaced atomically, keeping its permissions.
func FixDir(ctx context.Context, root string, o Options, fixed func(Finding)) (int, error) {
	n := 0
	var firstErr error
	err := walkSources(ctx, root, o, func(string) {}, func(p, lang string, src []byte) error {
		if lang != "go" || generated(src) {
			return nil
		}
		out, fs, err := Fix(p, src)
		if err != nil || len(fs) == 0 {
			return nil // unparsable files are reported by the check
		}
		if err := replaceFile(p, out); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			return nil
		}
		n += len(fs)
		for _, f := range fs {
			fixed(f)
		}
		return nil
	})
	if err == nil {
		err = firstErr
	}
	return n, err
}

var generatedRe = regexp.MustCompile(`(?m)^// Code generated .* DO NOT EDIT\.$`)

// generated reports a Go file made by a tool (go generate, protoc): a fix
// belongs in its generator.
func generated(src []byte) bool { return generatedRe.Match(src[:min(len(src), 4096)]) }

// replaceFile writes data over the regular file p through a temporary file
// renamed into place, so a symbolic link swapped in for p is replaced, not
// followed.
func replaceFile(p string, data []byte) error {
	st, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%s: not a regular file, not changed", p)
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), "."+filepath.Base(p)+".rewrap-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(st.Mode().Perm()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p)
}

func sourceLang(p string) string {
	switch strings.ToLower(filepath.Ext(p)) {
	case ".go":
		return "go"
	case ".py":
		return "python"
	case ".java", ".kt":
		return "java"
	}
	return ""
}

// testFile reports test sources, which are often insecure on purpose.
func testFile(p string) bool {
	b := filepath.Base(p)
	return strings.HasSuffix(b, "_test.go") || strings.HasPrefix(b, "test_") && strings.HasSuffix(b, ".py") || strings.HasSuffix(b, "_test.py") ||
		strings.HasSuffix(b, "Test.java") || strings.HasSuffix(b, "Tests.java") || strings.HasSuffix(b, "Test.kt") || b == "conftest.py" ||
		strings.Contains(filepath.ToSlash(p), "/src/test/")
}

var helperDirs = map[string]bool{"testutil": true, "testutils": true, "testkit": true, "testhelpers": true, "testing": true, "mocks": true, "fakes": true}

// testHelper reports whether a directory holds test-only helpers, such as
// internal/cryptotest or internal/testkit.
func testHelper(dir string) bool {
	base := filepath.Base(dir)
	if helperDirs[base] {
		return true
	}
	return strings.HasSuffix(base, "testing") || (strings.HasSuffix(base, "test") && filepath.Base(filepath.Dir(dir)) == "internal")
}

const maxSource = 8 << 20 // Go source files larger than this are skipped

func readLimited(p string, max int64) ([]byte, error) {
	f, err := store.OpenRegular(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err == nil && int64(len(b)) > max {
		return nil, fmt.Errorf("%s: larger than %d bytes, skipped", p, max)
	}
	return b, err
}

// ToFinding converts a misuse finding into a scan finding.
func ToFinding(f Finding) scan.Finding {
	r, _ := RuleByID(f.Rule)
	format := map[string]string{"Go": FormatMisuse, "Python": FormatMisusePython, "Java": FormatMisuseJava}[ruleLang(f.Rule)]
	risk := r.Risk
	if f.Risk > risk {
		risk = f.Risk
	}
	return scan.Finding{Location: f.File, Line: f.Line, Format: format, Risk: risk, Detail: f.Message, Advice: r.Why + " " + r.Fix,
		Migrate: scan.MigrateManual, Algorithms: []algo.Info{{Name: r.Title, Kind: algo.Unknown, Risk: risk}},
		Labels: map[string]string{"rule": f.Rule}}
}
