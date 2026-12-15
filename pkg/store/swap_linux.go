//go:build linux

package store

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// replaceIf puts tmp at p only if p still holds version. On Linux the two
// are swapped atomically and the file swapped out is checked: if a writer
// changed or replaced it meanwhile, it is swapped back, so their content is
// never lost. Filesystems without the swap fall back to check-then-rename.
func replaceIf(tmp, p, version string, want os.FileInfo) error {
	err := unix.Renameat2(unix.AT_FDCWD, tmp, unix.AT_FDCWD, p, unix.RENAME_EXCHANGE)
	switch {
	case errors.Is(err, unix.EINVAL), errors.Is(err, unix.ENOSYS), errors.Is(err, unix.ENOTSUP), errors.Is(err, unix.EOPNOTSUPP):
		return replaceIfPortable(tmp, p, version, want)
	case errors.Is(err, unix.ENOENT):
		return ErrChanged // the original was removed meanwhile
	case err != nil:
		return err
	}
	// What went in must be the file Rewrap wrote, and what came out the
	// version that was read; otherwise swap back, so nothing is lost.
	mine := landed(p, want) == nil
	if mine {
		if old, err := os.Lstat(tmp); err == nil && old.Mode().IsRegular() {
			if v, err := fileVersion(old); err == nil && v == version {
				return os.Remove(tmp)
			}
		}
	}
	if err := unix.Renameat2(unix.AT_FDCWD, tmp, unix.AT_FDCWD, p, unix.RENAME_EXCHANGE); err != nil {
		return fmt.Errorf("store: %s changed during the replace and could not be swapped back; the changed version is at %s: %w", p, tmp, err)
	}
	if !mine {
		return ErrStagingReplaced
	}
	return ErrChanged
}

// renameNoReplace renames old to new only if new does not exist.
func renameNoReplace(old, new string) error {
	err := unix.Renameat2(unix.AT_FDCWD, old, unix.AT_FDCWD, new, unix.RENAME_NOREPLACE)
	if errors.Is(err, unix.EEXIST) {
		return ErrExists
	}
	if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS) {
		return renameNoReplacePortable(old, new)
	}
	return err
}
