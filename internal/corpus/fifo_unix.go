// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"syscall"
)

// mkfifo makes a FIFO where a cloned repository could put one, to check
// that a scan does not hang on it.
func mkfifo(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return syscall.Mkfifo(path, 0o644)
}
