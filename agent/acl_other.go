// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build !windows

package agent

// restrict is a no-op where file modes already apply.
func restrict(string) error { return nil }
