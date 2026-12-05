//go:build unix

package store

import (
	"context"
	"os"
	"path/filepath"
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
