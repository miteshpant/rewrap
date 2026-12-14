package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A writer that replaces a file during a conditional replace keeps its
// content; an unchanged file is replaced.
func TestPutIfKeepsAConcurrentWrite(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	p := filepath.Join(dir, "f.txt")
	os.WriteFile(p, []byte("v1"), 0o640)
	st, _ := Open(ctx, dir)
	fs := st.(*FS)
	v1, _ := fs.Version(ctx, "f.txt")

	// Another writer replaces the file after the version was read.
	os.WriteFile(p+".new", []byte("theirs"), 0o640)
	os.Rename(p+".new", p)
	if err := fs.PutIf(ctx, "f.txt", strings.NewReader("ours"), 4, v1); !errors.Is(err, ErrChanged) {
		t.Fatalf("PutIf over a changed file: %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "theirs" {
		t.Fatalf("the other writer's content was lost: %q", b)
	}
	v2, _ := fs.Version(ctx, "f.txt")
	if err := fs.PutIf(ctx, "f.txt", strings.NewReader("ours"), 4, v2); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "ours" {
		t.Fatalf("not replaced: %q", b)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o640 {
		t.Errorf("mode %v", fi.Mode())
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".rewrap-*")); len(left) != 0 {
		t.Errorf("staging files left: %v", left)
	}
}

func TestPutNewAndDeleteIf(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, _ := Open(ctx, dir)
	fs := st.(*FS)
	if err := fs.PutNew(ctx, "a.rwp", strings.NewReader("one"), 3); err != nil {
		t.Fatal(err)
	}
	if err := fs.PutNew(ctx, "a.rwp", strings.NewReader("two"), 3); !errors.Is(err, ErrExists) {
		t.Fatalf("second PutNew: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "a.rwp")); string(b) != "one" {
		t.Fatalf("overwritten: %q", b)
	}
	v, _ := fs.Version(ctx, "a.rwp")
	os.WriteFile(filepath.Join(dir, "a.rwp"), []byte("changed!"), 0o644)
	if err := fs.DeleteIf(ctx, "a.rwp", v); !errors.Is(err, ErrChanged) {
		t.Fatalf("DeleteIf of a changed file: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "a.rwp")); string(b) != "changed!" {
		t.Fatalf("changed file lost: %q", b)
	}
	v, _ = fs.Version(ctx, "a.rwp")
	if err := fs.DeleteIf(ctx, "a.rwp", v); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "a.rwp")); !os.IsNotExist(err) {
		t.Fatal("not deleted")
	}
}

// A symbolic link swapped in for a file is not replaced (which would turn
// the link into a file and leave its target as it was).
func TestPutIfRefusesSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	ctx := context.Background()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "target"), []byte("x"), 0o644)
	os.Symlink(filepath.Join(dir, "target"), filepath.Join(dir, "f"))
	st, _ := Open(ctx, dir)
	if err := st.(*FS).PutIf(ctx, "f", strings.NewReader("y"), 1, ""); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("PutIf over a symlink: %v", err)
	}
}
