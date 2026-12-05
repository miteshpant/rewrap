package misuse

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

// FormatMisuse is the finding format for misuse findings.
const FormatMisuse = "Crypto misuse (Go)"

// Options tune a directory check.
type Options struct {
	IncludeTests bool // also check _test.go files (often intentionally insecure)
}

var skipDirs = map[string]bool{"vendor": true, "testdata": true, "node_modules": true, ".git": true}

// CheckDir analyzes every Go file under root and returns a scan result
// (one finding per misuse, with line numbers, for SARIF and reports).
func CheckDir(ctx context.Context, root string, o Options) (*scan.Result, error) {
	res := &scan.Result{Tool: "rewrap misuse", Version: scan.ToolVersion, Source: root, Started: time.Now().UTC(),
		Summary: scan.Summary{ByRisk: map[string]int{}, ByFormat: map[string]int{}, ByMigrate: map[string]int{}}}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			res.AddError(err.Error())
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
		if !strings.HasSuffix(p, ".go") || (!o.IncludeTests && strings.HasSuffix(p, "_test.go")) {
			return nil
		}
		src, err := os.ReadFile(p)
		if err != nil {
			res.AddError(err.Error())
			return nil
		}
		res.Summary.Objects++
		fs, err := CheckFile(p, src)
		if err != nil {
			res.AddError(err.Error())
			return nil
		}
		for _, f := range fs {
			res.Add(ToFinding(f), algo.RiskNone)
		}
		return nil
	})
	res.Finish()
	return res, err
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

// ToFinding converts a misuse finding into a scan finding.
func ToFinding(f Finding) scan.Finding {
	r, _ := RuleByID(f.Rule)
	return scan.Finding{Location: f.File, Line: f.Line, Format: FormatMisuse, Risk: r.Risk, Detail: f.Message, Advice: r.Why + " " + r.Fix,
		Migrate: scan.MigrateManual, Algorithms: []algo.Info{{Name: r.Title, Kind: algo.Unknown, Risk: r.Risk}},
		Labels: map[string]string{"rule": f.Rule}}
}
