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
