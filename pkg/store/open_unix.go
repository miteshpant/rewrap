//go:build unix

package store

import (
	"os"
	"syscall"
)

// openFlags opens without blocking: opening a FIFO for reading would
// otherwise wait for a writer forever.
const openFlags = os.O_RDONLY | syscall.O_NONBLOCK
