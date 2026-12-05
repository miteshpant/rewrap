package misuse

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"testing"
)

// FuzzCheck: source files are untrusted input; analysis must not panic, and
// a fix must always produce valid Go.
func FuzzCheck(f *testing.F) {
	files, _ := filepath.Glob("testdata/corpus/*.go")
	for _, p := range files {
		b, _ := os.ReadFile(p)
		f.Add(b)
	}
	f.Add([]byte(onlyRead))
	f.Add([]byte(mixed))
	f.Fuzz(func(t *testing.T, src []byte) {
		if _, err := CheckFile("f.go", src); err != nil {
			return
		}
		out, _, err := Fix("f.go", src)
		if err != nil {
			return
		}
		if _, err := parser.ParseFile(token.NewFileSet(), "f.go", out, 0); err != nil {
			t.Fatalf("fix produced invalid Go: %v\n%s", err, out)
		}
	})
}
