// SPDX-License-Identifier: FSL-1.1-ALv2

package migrateagent

import (
	"strings"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/pkg/scan"
)

func TestRunbook(t *testing.T) {
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	if md := Runbook("data", nil, now); !strings.Contains(md, "Nothing to do") {
		t.Errorf("empty: %s", md)
	}
	var fs []scan.Finding
	for i := 0; i < 60; i++ {
		fs = append(fs, scan.Finding{Location: "my data/x/f.rwp", Format: scan.FormatRWP, QuantumVulnerable: true})
	}
	fs = append(fs,
		scan.Finding{Location: "my data/b.crt", Format: scan.FormatCertificate, Labels: map[string]string{"not_after": "2028-01-01T00:00:00Z", "subject": "CN=b|x"}},
		scan.Finding{Location: "my data/a.crt", Format: scan.FormatCertificate, Labels: map[string]string{"not_after": "2026-01-01T00:00:00Z", "expired": "yes"}},
		scan.Finding{Location: "my data/key.pem", Format: scan.FormatPrivateKey},
	)
	md := Runbook("my data's", fs, now)
	for _, want := range []string{
		"rewrap-remediator plan 'my data'\\''s' --keyring <keyring.json>", // a path with a space and a quote, quoted for the shell
		"… and 10 more",                         // long lists are cut
		"| 1 | certificate | `my data/a.crt` |", // soonest expiry first
		"(expired)",
		"CN=b/x", // a | in a subject does not break the table
	} {
		if !strings.Contains(md, want) {
			t.Errorf("want %q in\n%s", want, md)
		}
	}
	if strings.Index(md, "a.crt") > strings.Index(md, "b.crt") || strings.Index(md, "b.crt") > strings.Index(md, "key.pem") {
		t.Error("order: expired, then by expiry, then undated")
	}
}
