//go:build unix

package store

import (
	"fmt"
	"os"
	"syscall"
)

// fileVersion identifies a file's content by device, inode, size and
// modification time, and refuses hard-linked files.
func fileVersion(fi os.FileInfo) (string, error) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Sprintf("%d:%d", fi.Size(), fi.ModTime().UnixNano()), nil
	}
	if st.Nlink > 1 {
		return "", ErrHardLinked
	}
	return fmt.Sprintf("%d:%d:%d:%d", st.Dev, st.Ino, fi.Size(), fi.ModTime().UnixNano()), nil
}

// copyOwner gives tmp the owner and group of the original. Failing to do so
// is an error: silently handing files to another user can lock applications
// out of their data.
func copyOwner(orig os.FileInfo, tmp string) error {
	st, ok := orig.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	cur, err := os.Stat(tmp)
	if err != nil {
		return err
	}
	if c, ok := cur.Sys().(*syscall.Stat_t); ok && c.Uid == st.Uid && c.Gid == st.Gid {
		return nil
	}
	if err := os.Lchown(tmp, int(st.Uid), int(st.Gid)); err != nil {
		return fmt.Errorf("store: cannot keep owner %d:%d of the original (run as its owner or as root): %w", st.Uid, st.Gid, err)
	}
	return nil
}

// syncDir makes a rename durable.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
