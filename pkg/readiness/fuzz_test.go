package readiness

import (
	"strings"
	"testing"
)

// FuzzParseTargets feeds target lists (contributed by pull request).
func FuzzParseTargets(f *testing.F) {
	f.Add("example.com\n# comment\nbank.example, banks\n")
	f.Add("[x]\n,,,\n\x00")
	f.Fuzz(func(t *testing.T, s string) { ParseTargets(strings.NewReader(s), "top") })
}
