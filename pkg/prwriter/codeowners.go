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
// syntax: the last matching pattern wins). In GitLab sections
// ([Section] @default-owners), a rule with no owners takes its section's
// default owners.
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

// reSection is a GitLab section header: [Name], ^[Name] (optional),
// [Name][2] (approvals), then its default owners.
var reSection = regexp.MustCompile(`^\^?\[[^\]]+\](?:\[\d+\])?(.*)$`)

// ParseOwners parses CODEOWNERS text.
func ParseOwners(b []byte) *Owners {
	o := &Owners{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	inSection := false
	var defaults []string
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		f := fields(line)
		if m := reSection.FindStringSubmatch(line); m != nil {
			inSection = true
			defaults = ownersIn(fields(m[1]))
			continue
		}
		if len(f) == 0 {
			continue
		}
		owners := ownersIn(f[1:])
		if len(f) == 1 && inSection {
			owners = defaults // a GitLab rule with no owners: the section's
		}
		if re := patternRE(f[0]); re != nil {
			o.rules = append(o.rules, ownerRule{re, owners})
		}
	}
	return o
}

// fields splits a line on white space that is not escaped ("\ " is a
// space in a path) and stops at a comment (" #").
func fields(line string) []string {
	var out []string
	var cur strings.Builder
	in := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '\\' && i+1 < len(line):
			i++
			cur.WriteByte(line[i])
			in = true
		case c == ' ' || c == '\t':
			if in {
				out = append(out, cur.String())
				cur.Reset()
				in = false
			}
		case c == '#' && !in:
			return out
		default:
			cur.WriteByte(c)
			in = true
		}
	}
	if in {
		out = append(out, cur.String())
	}
	return out
}

func ownersIn(words []string) []string {
	var owners []string
	for _, w := range words {
		if strings.HasPrefix(w, "@") || strings.Contains(w, "@") {
			owners = append(owners, w)
		}
	}
	return owners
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
	last := p[strings.LastIndex(p, "/")+1:]
	switch {
	case dir:
		suffix = "/.*$"
	case strings.Contains(last, "*") && !strings.Contains(last, "**"):
		// docs/* owns the files in docs, not those in its folders.
		suffix = "$"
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

// For returns the owners of a path (relative, with /), or nil. The last
// matching rule wins, in any section.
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
