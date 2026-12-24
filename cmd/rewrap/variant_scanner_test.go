//go:build rewrap_scanner && !rewrap_remediator && !rewrap_finder && !rewrap_agentwatch

package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestScannerCommands(t *testing.T) {
	want := sorted(everyCommand, sharedCommands, scannerCommands)
	if got := commandNames(); !slices.Equal(got, want) {
		t.Fatalf("rewrap-scanner commands\n got %v\nwant %v", got, want)
	}
	for _, c := range sorted(finderCommands, remediatorCommands, allOnlyCommands) {
		if code, out := runCLI(c); code != exitUsage || !strings.Contains(out, "unknown command") {
			t.Errorf("%s: exit %d, want unknown command\n%s", c, code, out)
		}
	}
}

// The scanner never edits code: misuse has no --fix, and a file with a
// fixable finding is left as it was.
func TestScannerMisuseHasNoFix(t *testing.T) {
	dir := t.TempDir()
	src := []byte("package p\n\nimport \"math/rand\"\n\nfunc k() []byte { b := make([]byte, 32); rand.Read(b); return b }\n")
	p := filepath.Join(dir, "k.go")
	if err := os.WriteFile(p, src, 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out := runCLI("misuse", "--fix", dir); code == exitOK || !strings.Contains(out, "not defined: -fix") {
		t.Fatalf("misuse --fix: exit %d\n%s", code, out)
	}
	runCLI("misuse", dir)
	if got, _ := os.ReadFile(p); string(got) != string(src) {
		t.Fatal("rewrap-scanner changed a source file")
	}
}
