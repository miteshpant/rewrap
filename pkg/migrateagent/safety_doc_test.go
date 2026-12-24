// SPDX-License-Identifier: FSL-1.1-ALv2

package migrateagent

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// docs/agent-safety.md cites a test for each defence: each must exist, so
// the page cannot claim a proof that was renamed or removed.
func TestSafetyPageCitesRealTests(t *testing.T) {
	page, err := os.ReadFile(filepath.Join("..", "..", "docs", "agent-safety.md"))
	if err != nil {
		t.Fatal(err)
	}
	cited := regexp.MustCompile("`(Test[A-Za-z0-9_]+)`").FindAllStringSubmatch(string(page), -1)
	if len(cited) < 10 {
		t.Fatalf("only %d tests cited", len(cited))
	}
	var src strings.Builder
	for _, dir := range []string{"pkg", "cmd", "internal"} {
		filepath.WalkDir(filepath.Join("..", "..", dir), func(p string, d os.DirEntry, err error) error {
			if err == nil && strings.HasSuffix(p, "_test.go") {
				b, _ := os.ReadFile(p)
				src.Write(b)
			}
			return nil
		})
	}
	for _, c := range cited {
		if !strings.Contains(src.String(), "func "+c[1]+"(") {
			t.Errorf("docs/agent-safety.md cites %s, which does not exist", c[1])
		}
	}
}
