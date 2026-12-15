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

// QA MIG-12: a new file made from an original (an upgraded copy kept next
// to it, an import) gets the original's access, not 0644 and the migrating
// user's ownership.
func TestNewFileTakesOriginalsAccess(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "secret.age")
	os.WriteFile(p, []byte("old"), 0o600)
	if os.Geteuid() == 0 {
		os.Chown(p, 65534, 65534)
	}
	exe := filepath.Join(dir, "tool.gpg")
	os.WriteFile(exe, []byte("old"), 0o755)
	os.Chmod(exe, 0o4755)
	st, _ := OpenFS(dir)
	ctx := context.Background()
	if err := st.PutNewFrom(ctx, "secret.pq.age", strings.NewReader("new"), 3, "secret.age"); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(filepath.Join(dir, "secret.pq.age"))
	if fi.Mode() != 0o600 {
		t.Errorf("mode %v, want 0600 like the original", fi.Mode())
	}
	if os.Geteuid() == 0 {
		if sys := fi.Sys().(*syscall.Stat_t); sys.Uid != 65534 || sys.Gid != 65534 {
			t.Errorf("owner %d:%d, want the original's 65534:65534", sys.Uid, sys.Gid)
		}
	}
	if err := st.PutNewFrom(ctx, "tool.pq.gpg", strings.NewReader("new"), 3, "tool.gpg"); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "tool.pq.gpg")); fi.Mode() != 0o644 {
		t.Errorf("mode %v, want 0644: no execute, setuid or other special bits", fi.Mode())
	}
	// No original (or a link in its place): the default.
	os.Symlink(p, filepath.Join(dir, "link.age"))
	if err := st.PutNewFrom(ctx, "link.pq.age", strings.NewReader("new"), 3, "link.age"); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "link.pq.age")); fi.Mode() != 0o644 {
		t.Errorf("mode %v, want 0644 when the original is a link", fi.Mode())
	}
}
