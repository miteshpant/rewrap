package misuse

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSuppressionNeedsTheRule(t *testing.T) {
	src := []byte("package p\nimport \"crypto/tls\"\nfunc f() *tls.Config {\n\treturn &tls.Config{InsecureSkipVerify: true} //rewrap:ignore go-weak-kdf wrong rule\n}\n")
	fs, err := CheckFile("p.go", src)
	if err != nil || len(fs) != 1 {
		t.Fatalf("a suppression for another rule must not hide the finding: %+v %v", fs, err)
	}
}

func TestCheckDirSkipsTestsAndHelpers(t *testing.T) {
	dir := t.TempDir()
	bad := "package p\nimport \"crypto/tls\"\nvar C = &tls.Config{InsecureSkipVerify: true}\nfunc f() { _ = &tls.Config{InsecureSkipVerify: true} }\n"
	for _, p := range []string{"app/main.go", "app/main_test.go", "internal/cryptotest/h.go", "testdata/x.go", "vendor/v/v.go"} {
		os.MkdirAll(filepath.Join(dir, filepath.Dir(p)), 0o755)
		os.WriteFile(filepath.Join(dir, p), []byte(bad), 0o644)
	}
	res, err := CheckDir(context.Background(), dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 2 {
		t.Fatalf("%+v", res.Findings)
	}
	for _, f := range res.Findings {
		if !strings.HasSuffix(f.Location, "app/main.go") || (f.Line != 3 && f.Line != 4) {
			t.Fatalf("%+v", f)
		}
	}
	if res.Findings[0].Labels["rule"] != "go-tls-insecure" || res.Findings[0].Format != FormatMisuse {
		t.Fatalf("labels %+v", res.Findings[0])
	}
	res, _ = CheckDir(context.Background(), dir, Options{IncludeTests: true})
	if len(res.Findings) != 6 {
		t.Fatalf("with tests: %d", len(res.Findings))
	}
}
