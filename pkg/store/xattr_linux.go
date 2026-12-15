//go:build linux

package store

import (
	"bytes"
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// copyXattrs copies extended attributes (retention labels, SELinux
// contexts, ACLs) from the file at src to the open file dst. src is read
// without following a symbolic link and dst is written through its
// descriptor, so a name swapped for a link meanwhile can neither supply
// another file's attributes (such as security.capability) nor receive them.
// Filesystems without xattr support are ignored.
func copyXattrs(src string, dst *os.File) error {
	size, err := unix.Llistxattr(src, nil)
	if err != nil || size == 0 {
		return nil
	}
	buf := make([]byte, size)
	n, err := unix.Llistxattr(src, buf)
	if err != nil {
		return nil
	}
	fd := int(dst.Fd())
	for _, name := range bytes.Split(buf[:n], []byte{0}) {
		if len(name) == 0 {
			continue
		}
		vs, err := unix.Lgetxattr(src, string(name), nil)
		if err != nil {
			continue
		}
		v := make([]byte, vs)
		vn, err := unix.Lgetxattr(src, string(name), v)
		if err != nil {
			continue
		}
		if err := unix.Fsetxattr(fd, string(name), v[:vn], 0); err != nil && !errors.Is(err, unix.ENOTSUP) && !errors.Is(err, unix.EPERM) {
			return err
		}
	}
	return nil
}
