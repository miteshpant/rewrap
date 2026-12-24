package misuse

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miteshpant/rewrap/pkg/algo"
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

// SCF-24: a fixed AEAD nonce is critical in every language, as in Go; a
// fixed CBC IV stays high. The rule IDs (and their suppressions) are kept.
func TestFixedNonceSameRiskEveryLanguage(t *testing.T) {
	risk := func(name, src string) (string, algo.Risk) {
		var fs []Finding
		switch {
		case strings.HasSuffix(name, ".py"):
			fs = CheckPython(name, []byte(src))
		case strings.HasSuffix(name, ".java"):
			fs = CheckJava(name, []byte(src))
		default:
			fs, _ = CheckFile(name, []byte(src))
		}
		for _, f := range fs {
			if strings.Contains(f.Rule, "static") {
				return f.Rule, ToFinding(f).Risk
			}
		}
		return "", algo.RiskNone
	}
	for _, c := range []struct {
		name, src, rule string
		want            algo.Risk
	}{
		{"a.go", "package main\n\nimport (\"crypto/aes\"; \"crypto/cipher\"; \"os\")\n\nfunc main() {\n\tb, _ := aes.NewCipher([]byte(os.Getenv(\"K\")))\n\tg, _ := cipher.NewGCM(b)\n\tg.Seal(nil, make([]byte, 12), []byte(\"x\"), nil)\n}\n", "go-static-nonce", algo.RiskCritical},
		{"a.py", "import os\nfrom Crypto.Cipher import AES\nc = AES.new(os.urandom(32), AES.MODE_GCM, nonce=b\"000000000000\")\n", "py-static-iv", algo.RiskCritical},
		{"b.py", "import os\nfrom cryptography.hazmat.primitives.ciphers import modes\nm = modes.GCM(b\"000000000000\")\n", "py-static-iv", algo.RiskCritical},
		{"c.py", "import os\nfrom Crypto.Cipher import AES\nc = AES.new(os.urandom(32), AES.MODE_CBC, iv=b\"0000000000000000\")\n", "py-static-iv", algo.RiskHigh},
		{"A.java", "import javax.crypto.spec.*;\nclass A { void f() { byte[] n = new byte[12]; GCMParameterSpec s = new GCMParameterSpec(128, n); } }\n", "java-static-iv", algo.RiskCritical},
		{"B.java", "import javax.crypto.spec.*;\nclass B { void f() { byte[] iv = new byte[16]; IvParameterSpec s = new IvParameterSpec(iv); } }\n", "java-static-iv", algo.RiskHigh},
	} {
		rule, r := risk(c.name, c.src)
		if rule != c.rule || r != c.want {
			t.Errorf("%s: %s at %s, want %s at %s", c.name, rule, r, c.rule, c.want)
		}
	}
}
