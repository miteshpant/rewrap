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
