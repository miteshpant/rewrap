//go:build !linux

package store

import "os"

// replaceIf puts tmp at p only if p still holds version. Without an atomic
// swap, a writer can still slip in between the check and the rename.
func replaceIf(tmp, p, version string, want os.FileInfo) error {
	return replaceIfPortable(tmp, p, version, want)
}

func renameNoReplace(old, new string) error { return renameNoReplacePortable(old, new) }
