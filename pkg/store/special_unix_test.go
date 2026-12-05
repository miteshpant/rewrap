//go:build unix

package store

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestSpecialFilesNeverBlock(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "evil.gpg")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Skip("mkfifo:", err)
	}
	st, err := OpenFS(fifo)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, _, err := st.ReadHead(context.Background(), st.single, 1024); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("reading a FIFO must fail, not succeed")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("reading a FIFO blocked")
	}
	zero := filepath.Join(dir, "zero.gpg")
	os.Symlink("/dev/zero", zero)
	st, _ = OpenFS(zero)
	if _, _, err := st.ReadHead(context.Background(), st.single, 1024); err == nil {
		t.Fatal("reading a device must fail")
	}
}

// A root reached through a symlinked directory (on macOS, /var is a link to
// /private/var) is reported as the path the user gave, so plans and
// allowlists written with that path still match; reads and writes go to the
// real directory.
func TestSymlinkedRootKeepsGivenPath(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	os.Mkdir(real, 0o755)
	os.WriteFile(filepath.Join(real, "a.txt"), []byte("x"), 0o644)
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skip(err)
	}
	s, err := OpenFS(link)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.URL("a.txt"); got != filepath.Join(link, "a.txt") {
		t.Fatalf("URL = %s, want it under %s", got, link)
	}
	if err := s.Put(context.Background(), "b.txt", strings.NewReader("y"), 1); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(real, "b.txt")); err != nil || string(b) != "y" {
		t.Fatalf("write did not reach the real directory: %q %v", b, err)
	}
	if fi, _ := os.Lstat(link); fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("the link itself was replaced")
	}
}
