package misuse

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const onlyRead = `package p

import (
	"crypto/tls"
	"math/rand"
)

func NewKey() []byte {
	key := make([]byte, 32)
	rand.Read(key)
	return key
}

func Config() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS10} }
`

const mixed = `package p

import "math/rand"

func Token() []byte {
	token := make([]byte, 16)
	rand.Read(token)
	return token
}

func Jitter() int { return rand.Intn(100) }
`

func TestFixCompilesAndClears(t *testing.T) {
	for name, src := range map[string]string{"only.go": onlyRead, "mixed.go": mixed} {
		out, fixed, err := Fix(name, []byte(src))
		if err != nil {
			t.Fatal(err)
		}
		if len(fixed) == 0 {
			t.Fatalf("%s: nothing fixed", name)
		}
		after, _ := CheckFile(name, out)
		for _, f := range after {
			if f.Rule == "go-math-rand-secret" || f.Rule == "go-tls-old-version" {
				t.Fatalf("%s: still flagged after fix: %+v\n%s", name, f, out)
			}
		}
		if !strings.Contains(string(out), `"crypto/rand"`) {
			t.Fatalf("%s: crypto/rand not imported:\n%s", name, out)
		}
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module p\n\ngo 1.24\n"), 0o644)
		os.WriteFile(filepath.Join(dir, name), out, 0o644)
		cmd := exec.Command("go", "vet", "./...")
		cmd.Dir = dir
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: fixed code does not build: %v\n%s\n%s", name, err, b, out)
		}
	}
	if strings.Contains(string(must(Fix("mixed.go", []byte(mixed)))), "rand.Intn") == false {
		t.Fatal("unrelated math/rand use must stay")
	}
}

func must(b []byte, _ []Finding, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

func TestFixLeavesOtherRulesAlone(t *testing.T) {
	src := "package p\nimport \"crypto/tls\"\nvar C = &tls.Config{InsecureSkipVerify: true}\n"
	out, fixed, err := Fix("p.go", []byte(src))
	if err != nil || len(fixed) != 0 || string(out) != src {
		t.Fatalf("changed code it should only report: %v %v\n%s", fixed, err, out)
	}
}
