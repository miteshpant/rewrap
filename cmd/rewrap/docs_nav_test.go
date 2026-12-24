package main

import (
	"os"
	"path/filepath"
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
