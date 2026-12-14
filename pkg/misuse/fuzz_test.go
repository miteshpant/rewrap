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

// FuzzPolyglot: any Python or Java source is checked without panicking.
func FuzzPolyglot(f *testing.F) {
	f.Add([]byte("x = AES.new(b'k', AES.MODE_ECB, iv=b'0')\nrequests.get(u, verify=False)\n"))
	f.Add([]byte("class A { void checkServerTrusted(X509Certificate[] c, String a) {} }"))
	f.Fuzz(func(t *testing.T, src []byte) {
		CheckPython("f.py", src)
		CheckJava("F.java", src)
	})
}
