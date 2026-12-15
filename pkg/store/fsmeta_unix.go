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
//
// It works on the open file (fstat, fchown), never on its name: the staging
// folder may be writable by others, who could otherwise swap the name for a
// link and have the owner of some other file changed.
func copyOwner(orig os.FileInfo, tmp *os.File) error {
	st, ok := orig.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	cur, err := tmp.Stat()
	if err != nil {
		return err
	}
	if c, ok := cur.Sys().(*syscall.Stat_t); ok && c.Uid == st.Uid && c.Gid == st.Gid {
		return nil
	}
	if err := tmp.Chown(int(st.Uid), int(st.Gid)); err != nil {
		return fmt.Errorf("store: cannot keep owner %d:%d of the original (run as its owner or as root): %w", st.Uid, st.Gid, err)
	}
	return nil
}

// copyOwnerNew gives a new file derived from orig the owner and group of
// orig. Only root may give a file away, so other users keep the file
// (its mode is already no more open than the original's) and only try to
// set the group, which they may if they belong to it. Like copyOwner it
// works on the open file only.
func copyOwnerNew(orig os.FileInfo, tmp *os.File) error {
	st, ok := orig.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	if os.Geteuid() == 0 {
		return copyOwner(orig, tmp)
	}
	cur, err := tmp.Stat()
	if err != nil {
		return err
	}
	if c, ok := cur.Sys().(*syscall.Stat_t); ok && c.Gid != st.Gid {
		tmp.Chown(-1, int(st.Gid)) // best effort: not a member, keep the user's group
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
