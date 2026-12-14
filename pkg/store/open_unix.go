//go:build unix

package store

import (
	"os"
	"syscall"
)

// openFlags opens without blocking: opening a FIFO for reading would
// otherwise wait for a writer forever.
// O_NOFOLLOW: a symbolic link swapped in for a file is refused, not
// followed.
const openFlags = os.O_RDONLY | syscall.O_NONBLOCK | syscall.O_NOFOLLOW
