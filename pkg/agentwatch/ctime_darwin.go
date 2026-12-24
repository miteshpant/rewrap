// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build darwin

package agentwatch

import (
	"io/fs"
	"syscall"
	"time"
)

// changeTime is when a file's metadata last changed (its ctime), which,
// unlike its modification time, its owner cannot set back.
func changeTime(fi fs.FileInfo) (time.Time, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return time.Time{}, false
	}
	return time.Unix(st.Ctimespec.Unix()), true
}
