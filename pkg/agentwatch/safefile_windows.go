// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build windows

package agentwatch

import "os"

// Windows has no FIFOs in the file system; named pipes live under \\.\pipe.
const openNonblock = 0

func clearNonblock(*os.File) {}
