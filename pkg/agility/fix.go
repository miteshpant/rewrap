// SPDX-License-Identifier: FSL-1.1-ALv2

package agility

import (
	"fmt"

	"github.com/miteshpant/rewrap/pkg/scan"
)

// FixCover says how much of a piece of work `rewrap fix` takes on:
// deterministic rules (configuration and dependency files), its model
// (source code, checked by its gate and reviewed in a pull request), or
// a runbook (stored data and certificates, which it plans but never
// changes).
type FixCover struct {
	Rules   int `json:"rules,omitempty"`
	Model   int `json:"model,omitempty"`
	Runbook int `json:"runbook,omitempty"`
}

func (c FixCover) Total() int { return c.Rules + c.Model + c.Runbook }

// FixKind is how `rewrap fix` handles a finding: "rules", "model",
// "runbook" or "".
func FixKind(f scan.Finding) string {
	switch f.Format {
	case scan.FormatTLSConfig, scan.FormatSSHConfig, scan.FormatManifest:
		return "rules"
	case scan.FormatCode:
		switch f.Labels["language"] {
		case "go", "python", "js", "ts", "java":
			return "model"
		}
	case scan.FormatRWP, scan.FormatOpenPGP, scan.FormatAge, scan.FormatCMS, scan.FormatZip, scan.FormatJWE, scan.FormatOpenSSL,
		scan.FormatCertificate, scan.FormatPrivateKey, scan.FormatCSR, scan.FormatJKS, scan.FormatSSHKey, scan.FormatPuTTY,
		scan.FormatSSHCert, scan.FormatOpenPGPKey, scan.FormatAgeIdentity:
		return "runbook"
	}
	return ""
}

func (c *FixCover) add(kind string) {
	switch kind {
	case "rules":
		c.Rules++
	case "model":
		c.Model++
	case "runbook":
		c.Runbook++
	}
}

// fixEffort is the time, in days, for work `rewrap fix` rules do: the
// change is made and checked by Rewrap, so what is left is review,
// merge and deployment.
var fixEffort = [2]float64{0.5, 2}

// withFix re-estimates an item whose every finding the rules fix.
func withFix(it *Item) bool {
	if it.Fix == nil || it.Fix.Rules != it.Findings || (it.Path != Config && it.Path != Library) {
		return false
	}
	it.Effort = fixEffort
	it.Why = fmt.Sprintf("rewrap fix rules make and check all %d changes (rewrap fix --pr); review, merge and deploy", it.Findings)
	return true
}
