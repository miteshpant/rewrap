// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build windows

package agent

import (
	"fmt"
	"os/exec"
)

// restrict limits path to SYSTEM (the agent service) and Administrators:
// Windows ignores Unix modes, and files under ProgramData are readable by
// every local user by default.
func restrict(path string) error {
	out, err := exec.Command("icacls", path, "/inheritance:r", "/grant:r", "*S-1-5-18:F", "*S-1-5-32-544:F").CombinedOutput()
	if err != nil {
		return fmt.Errorf("enroll: restrict %s: %v: %s", path, err, out)
	}
	return nil
}
