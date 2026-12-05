//go:build linux

package store

import (
	"bytes"
	"errors"
	"syscall"
)

// copyXattrs copies extended attributes (retention labels, SELinux
// contexts, ACLs) from src to dst. Filesystems without xattr support are
// ignored.
func copyXattrs(src, dst string) error {
	size, err := syscall.Listxattr(src, nil)
	if err != nil || size == 0 {
		if errors.Is(err, syscall.ENOTSUP) {
			return nil
		}
		return nil
	}
	buf := make([]byte, size)
	n, err := syscall.Listxattr(src, buf)
	if err != nil {
		return nil
	}
	for _, name := range bytes.Split(buf[:n], []byte{0}) {
		if len(name) == 0 {
			continue
		}
		vs, err := syscall.Getxattr(src, string(name), nil)
		if err != nil {
			continue
		}
		v := make([]byte, vs)
		vn, err := syscall.Getxattr(src, string(name), v)
		if err != nil {
			continue
		}
		if err := syscall.Setxattr(dst, string(name), v[:vn], 0); err != nil && !errors.Is(err, syscall.ENOTSUP) && !errors.Is(err, syscall.EPERM) {
			return err
		}
	}
	return nil
}
