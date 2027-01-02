package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every page in docs/ is on the docs site: a page missing from the
// navigation is only reachable by a link, and easy to miss.
func TestDocsNavigationListsEveryPage(t *testing.T) {
	nav, err := os.ReadFile(filepath.Join("..", "..", "mkdocs.yml"))
	if err != nil {
		t.Fatal(err)
	}
	pages, _ := filepath.Glob(filepath.Join("..", "..", "docs", "*.md"))
	if len(pages) == 0 {
		t.Fatal("no docs pages found")
	}
	for _, p := range pages {
		b := filepath.Base(p)
		if !strings.Contains(string(nav), " "+b+"\n") {
			t.Errorf("docs/%s is not in mkdocs.yml's nav", b)
		}
	}
}

// The README's catalog names every command: a new command cannot ship
// without saying what it does and where to read more.
func TestReadmeCatalogListsEveryCommand(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	start := strings.Index(s, "## What Rewrap does\n")
	if start < 0 {
		t.Fatal("README has no \"What Rewrap does\" catalog")
	}
	cat := s[start:]
	if end := strings.Index(cat[3:], "\n## "); end > 0 {
		cat = cat[:end+3]
	}
	for c := range commands {
		if c == "version" || c == "help" {
			continue
		}
		if !regexp.MustCompile("`(rewrap(-[a-z]+)? )?" + regexp.QuoteMeta(c) + "[` ]").MatchString(cat) {
			t.Errorf("the README catalog does not list %q", c)
		}
	}
}

// TR-13: the migration guide explains, in one place, which migrations keep
// the originals and which replace them, and the flags that change each.
func TestMigratingExplainsKeptAndReplaced(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "docs", "migrating.md"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	i := strings.Index(s, "### Kept or replaced: the originals")
	if i < 0 {
		t.Fatal("docs/migrating.md has no section on kept and replaced originals")
	}
	sec := s[i:]
	if j := strings.Index(sec[4:], "\n## "); j >= 0 {
		sec = sec[:j+4]
	}
	for _, want := range []string{"--replace-original", "--keep-original", "age", "CMS", "ZIP", "OpenPGP", "still quantum-vulnerable"} {
		if !strings.Contains(sec, want) {
			t.Errorf("the section does not mention %q", want)
		}
	}
}

// NIST's schedule of December 30, 2026 superseded the 2030/2035 dates; the
// pages people read first must not cite the old ones, and must point at
// the drill for the 2027 cutoff. The README also says up front that Rewrap
// is free for internal use with no sign-up.
func TestDocsCiteNISTScheduleOfDecember2026(t *testing.T) {
	for _, p := range []string{"README.md", filepath.Join("docs", "index.md")} {
		b, err := os.ReadFile(filepath.Join("..", "..", p))
		if err != nil {
			t.Fatal(err)
		}
		s := strings.Join(strings.Fields(string(b)), " ")
		for _, old := range []string{"deprecate RSA and elliptic-curve cryptography after 2030", "deprecate RSA and ECC in the 2030s", "disallowed after 2035"} {
			if strings.Contains(s, old) {
				t.Errorf("%s still says %q", p, old)
			}
		}
		if !strings.Contains(s, "December 30, 2026") || !strings.Contains(s, "after 2027") || !strings.Contains(s, "after 2032") {
			t.Errorf("%s does not give NIST's December 30, 2026 dates", p)
		}
	}
	b, _ := os.ReadFile(filepath.Join("..", "..", "README.md"))
	top := string(b[:min(len(b), 400)])
	if !strings.Contains(top, "Free for internal use, no sign-up.") {
		t.Error("README does not say near the top that Rewrap is free for internal use with no sign-up")
	}
	if !strings.Contains(string(b), "rewrap drill --scenario nist-2027") {
		t.Error("README does not point at the nist-2027 drill")
	}
}
