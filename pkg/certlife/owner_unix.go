//go:build unix

package certlife

import (
	"os"
	"syscall"
)

const noFollow = syscall.O_NOFOLLOW

// keepOwner gives the staged file the owner and group of the file it
// replaces, through its descriptor.
func keepOwner(tmp *os.File, old os.FileInfo) error {
	st, ok := old.Sys().(*syscall.Stat_t)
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
	return tmp.Chown(int(st.Uid), int(st.Gid))
}
