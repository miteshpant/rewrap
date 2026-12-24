// SPDX-License-Identifier: FSL-1.1-ALv2

package migrateagent

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// stdlibOnly refuses imports outside the standard library, unsafe, and
// math/rand: a change may not bring in cryptography from elsewhere.
func stdlibOnly(path string, src []byte) error {
	f, err := parser.ParseFile(token.NewFileSet(), path, src, parser.ImportsOnly)
	if err != nil {
		return fmt.Errorf("%s does not parse: %v", path, err)
	}
	for _, im := range f.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		first := strings.SplitN(p, "/", 2)[0]
		switch {
		case strings.Contains(first, "."):
			return fmt.Errorf("%s imports %s: only the standard library is allowed", path, p)
		case p == "unsafe" || p == "C" || strings.HasPrefix(p, "crypto/internal") || p == "math/rand" || p == "math/rand/v2":
			return fmt.Errorf("%s imports %s", path, p)
		}
	}
	return nil
}

// copyModule copies regular files, skipping .git, nested modules and
// anything over limits.
func copyModule(from, to string) error {
	files, size := 0, int64(0)
	return filepath.WalkDir(from, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, p)
		if d.IsDir() {
			if rel != "." && (d.Name() == ".git" || d.Name() == "node_modules") {
				return filepath.SkipDir
			}
			if rel != "." {
				if _, err := os.Lstat(filepath.Join(p, "go.mod")); err == nil {
					return filepath.SkipDir // another module
				}
			}
			return os.MkdirAll(filepath.Join(to, rel), 0o755)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		files++
		size += fi.Size()
		if files > 20000 || size > 500<<20 {
			return fmt.Errorf("the module is larger than the agent copies (20,000 files, 500 MB)")
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(to, rel), b, 0o644)
	})
}

func firstLines(s string, n int) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	if len(l) > n {
		l = l[:n]
	}
	return strings.Join(l, " | ")
}

func wellFormedXML(b []byte) error {
	d := xml.NewDecoder(bytes.NewReader(b))
	for {
		if _, err := d.Token(); err == io.EOF {
			return nil
		} else if err != nil {
			return err
		}
	}
}
