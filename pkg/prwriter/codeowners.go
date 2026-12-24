// SPDX-License-Identifier: FSL-1.1-ALv2

package prwriter

import (
	"bufio"
	"bytes"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

// Owners maps paths to owners with a CODEOWNERS file (GitHub and GitLab
// syntax: the last matching pattern wins; GitLab [Section] headers are
// read as plain rules).
type Owners struct {
	rules []ownerRule
	File  string // the CODEOWNERS file read, relative; "" if none
}

type ownerRule struct {
	re     *regexp.Regexp
	owners []string
}

// LoadOwners reads the first CODEOWNERS file of a repository.
func LoadOwners(root string) *Owners {
	for _, rel := range []string{".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS", ".gitlab/CODEOWNERS"} {
		fi, err := os.Lstat(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > 1<<20 {
			continue
		}
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			continue
		}
		o := ParseOwners(b)
		o.File = rel
		return o
	}
	return &Owners{}
}

// ParseOwners parses CODEOWNERS text.
func ParseOwners(b []byte) *Owners {
	o := &Owners{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if i := strings.Index(line, " #"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" || line[0] == '#' || line[0] == '[' || line[0] == '^' {
			continue
		}
		f := strings.Fields(line)
		var owners []string
		for _, w := range f[1:] {
			if strings.HasPrefix(w, "@") || strings.Contains(w, "@") {
				owners = append(owners, w)
			}
		}
		if re := patternRE(f[0]); re != nil {
			o.rules = append(o.rules, ownerRule{re, owners})
		}
	}
	return o
}

// patternRE turns a gitignore-style pattern into a regexp over a
// repository-relative path.
func patternRE(p string) *regexp.Regexp {
	anchored := strings.HasPrefix(p, "/") || strings.Contains(strings.TrimSuffix(p, "/"), "/")
	p = strings.TrimPrefix(p, "/")
	dir := strings.HasSuffix(p, "/")
	p = strings.TrimSuffix(p, "/")
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		switch c := p[i]; c {
		case '*':
			if i+1 < len(p) && p[i+1] == '*' {
				b.WriteString(".*")
				i++
				if i+1 < len(p) && p[i+1] == '/' {
					i++
					b.WriteString("/?")
				}
			} else {
				b.WriteString("[^/]*")
			}
		case '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	prefix := "^"
	if !anchored {
		prefix = "^(?:.*/)?"
	}
	suffix := "(?:/.*)?$" // a directory owns what is below it
	if dir {
		suffix = "/.*$"
	}
	if p == "*" {
		return regexp.MustCompile("^.*$")
	}
	re, err := regexp.Compile(prefix + b.String() + suffix)
	if err != nil {
		return nil
	}
	return re
}

// For returns the owners of a path (relative, with /), or nil.
func (o *Owners) For(p string) []string {
	p = path.Clean(strings.TrimPrefix(p, "/"))
	var owners []string
	for _, r := range o.rules {
		if r.re.MatchString(p) {
			owners = r.owners // the last match wins, even an empty one
		}
	}
	return owners
}
