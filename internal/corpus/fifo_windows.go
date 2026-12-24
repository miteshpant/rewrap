// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build windows

package main

// mkfifo: Windows has no FIFOs in the file system; nothing to make.
func mkfifo(string) error { return nil }
