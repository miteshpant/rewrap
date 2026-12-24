// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build !windows

package agentwatch

import (
	"os"
	"syscall"
)

const openNonblock = syscall.O_NONBLOCK

// clearNonblock turns blocking reads back on for a regular file.
func clearNonblock(f *os.File) { syscall.SetNonblock(int(f.Fd()), false) }
