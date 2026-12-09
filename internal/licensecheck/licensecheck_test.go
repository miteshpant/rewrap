// Package licensecheck keeps the license files and headers consistent with
// LICENSING.md: the code is FSL-1.1-ALv2 (the root LICENSE), the SDKs in
// sdk/ are Apache-2.0 and the specification in spec/ is CC-BY-4.0. A stray
// LICENSE file or SPDX header would silently change the terms of the code
// it sits next to.
package licensecheck

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const root = "../.."

var spdx = regexp.MustCompile(`SPDX-License-Identifier:\s*([A-Za-z0-9.+-]+)`)

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, p))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestLicenseFiles(t *testing.T) {
	want := map[string]string{
		"LICENSE":      "Functional Source License, Version 1.1, ALv2 Future License",
		"sdk/LICENSE":  "Apache License",
		"spec/LICENSE": "Attribution 4.0",
	}
	for p, phrase := range want {
		if !strings.Contains(read(t, p), phrase) {
			t.Errorf("%s does not contain %q", p, phrase)
		}
	}
	if !strings.Contains(read(t, "LICENSE"), "Copyright 2026 Mitesh Pant") {
		t.Error("LICENSE has no filled-in copyright notice")
	}
	// No other LICENSE files: each one would override the root license
	// for its directory.
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if d.IsDir() && (strings.HasPrefix(d.Name(), ".") && rel != "." || d.Name() == "node_modules" || d.Name() == "target") {
			return filepath.SkipDir
		}
		if !d.IsDir() && strings.HasPrefix(d.Name(), "LICENSE") {
			if _, ok := want[filepath.ToSlash(rel)]; !ok {
				t.Errorf("unexpected license file %s: update LICENSING.md and this test if it is intended", rel)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Source files that carry an SPDX header must name the license of their
// directory.
func TestSPDXHeaders(t *testing.T) {
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() && (strings.HasPrefix(d.Name(), ".") && rel != "." || d.Name() == "node_modules" || d.Name() == "target" || rel == "internal/licensecheck") {
			return filepath.SkipDir
		}
		ext := filepath.Ext(p)
		if d.IsDir() || (ext != ".go" && ext != ".js" && ext != ".ts" && ext != ".py" && ext != ".java") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		head := string(b[:min(len(b), 2048)])
		for _, m := range spdx.FindAllStringSubmatch(head, -1) {
			want := "FSL-1.1-ALv2"
			if strings.HasPrefix(rel, "sdk/") {
				want = "Apache-2.0"
			}
			if m[1] != want {
				t.Errorf("%s: SPDX-License-Identifier %s, want %s", rel, m[1], want)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// The SDK package manifests must match sdk/LICENSE.
func TestSDKManifests(t *testing.T) {
	for p, s := range map[string]string{
		"sdk/python/pyproject.toml":   `license = "Apache-2.0"`,
		"sdk/typescript/package.json": `"license": "Apache-2.0"`,
		"sdk/java/pom.xml":            `<name>Apache-2.0</name>`,
	} {
		if !strings.Contains(read(t, p), s) {
			t.Errorf("%s does not declare %s", p, s)
		}
	}
}
