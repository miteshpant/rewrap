// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build !linux && !darwin

package agentwatch

import (
	"io/fs"
	"time"
)

// changeTime is not read on this system: the modification time is used.
func changeTime(fs.FileInfo) (time.Time, bool) { return time.Time{}, false }
