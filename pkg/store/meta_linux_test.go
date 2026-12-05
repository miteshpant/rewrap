//go:build linux

package store

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestReplacementKeepsOwnerModeAndXattrs(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.rwp")
	os.WriteFile(p, []byte("old"), 0o640)
	if os.Geteuid() == 0 {
		os.Chown(p, 65534, 65534)
	}
	xattr := syscall.Setxattr(p, "user.retention", []byte("7y"), 0) == nil
	st, _ := OpenFS(dir)
	v, err := st.Version(context.Background(), "a.rwp")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutIf(context.Background(), "a.rwp", strings.NewReader("new"), 3, v); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(p)
	if fi.Mode().Perm() != 0o640 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	if os.Geteuid() == 0 {
		if sys := fi.Sys().(*syscall.Stat_t); sys.Uid != 65534 || sys.Gid != 65534 {
			t.Errorf("owner changed to %d:%d", sys.Uid, sys.Gid)
		}
	}
	if xattr {
		buf := make([]byte, 16)
		n, err := syscall.Getxattr(p, "user.retention", buf)
		if err != nil || string(buf[:n]) != "7y" {
			t.Errorf("extended attribute lost: %v %q", err, buf[:n])
		}
	}
	// A stale version is refused.
	if err := st.PutIf(context.Background(), "a.rwp", strings.NewReader("x"), 1, v); err != ErrChanged {
		t.Fatalf("stale version accepted: %v", err)
	}
}
