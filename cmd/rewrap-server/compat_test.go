package main

import (
	"flag"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/miteshpant/rewrap/server"
)

var updateSurface = flag.Bool("update-surface", false, "rewrite testdata/api-surface.txt after an intended change")

// The REST API's routes and the JSON fields of what it exchanges (agents,
// the web UI, SDKs, CI pipelines, report files) are part of the
// compatibility promise (docs/compatibility.md). A route or field that
// disappears or is renamed fails this test; a new one must be recorded.
func TestAPISurface(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "ee.json")
	os.WriteFile(cfg, []byte(`{"scim": {"token_env": "COMPAT_SCIM_TOKEN"}, "audit_forward": {"url": "http://127.0.0.1:9/never", "interval": "1h"}}`), 0o600)
	t.Setenv("COMPAT_SCIM_TOKEN", strings.Repeat("x", 40))
	s, err := server.New(server.Config{DBPath: filepath.Join(dir, "r.db"), AdminToken: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := loadExtensionsFrom(s, cfg); err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, p := range s.Patterns() {
		if p == "GET /" {
			continue // the web UI's files
		}
		lines = append(lines, "route "+p)
	}
	// JSON fields of the types the API, agents and reports exchange.
	root := filepath.Join("..", "..")
	for _, src := range []struct{ file, pkg string }{
		{"server/api/api.go", "api"},
		{"pkg/scan/run.go", "scan"},
		{"pkg/scan/detect.go", "scan"},
		{"pkg/algo/algo.go", "algo"},
		{"pkg/plan/plan.go", "plan"},
		{"pkg/migrate/migrate.go", "migrate"},
	} {
		lines = append(lines, jsonFields(t, filepath.Join(root, src.file), src.pkg)...)
	}
	sort.Strings(lines)
	checkSurface(t, "testdata/api-surface.txt", lines, *updateSurface)
}

// jsonFields lists "json Type.field" for every exported struct's tagged
// fields in a source file.
func jsonFields(t *testing.T, path, pkg string) []string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	var out []string
	ast.Inspect(f, func(n ast.Node) bool {
		ts, ok := n.(*ast.TypeSpec)
		if !ok || !ts.Name.IsExported() {
			return true
		}
		st, ok := ts.Type.(*ast.StructType)
		if !ok {
			return true
		}
		for _, fld := range st.Fields.List {
			if fld.Tag == nil {
				continue
			}
			tag := reflect.StructTag(strings.Trim(fld.Tag.Value, "`")).Get("json")
			name, _, _ := strings.Cut(tag, ",")
			if name == "" || name == "-" {
				continue
			}
			out = append(out, "json "+pkg+"."+ts.Name.Name+"."+name)
		}
		return true
	})
	return out
}

func checkSurface(t *testing.T, path string, now []string, update bool) {
	t.Helper()
	if update {
		os.MkdirAll(filepath.Dir(path), 0o755)
		if err := os.WriteFile(path, []byte(strings.Join(now, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%s missing: run go test -run Surface -update-surface", path)
	}
	have, had := map[string]bool{}, map[string]bool{}
	for _, l := range now {
		have[l] = true
	}
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		had[l] = true
		if !have[l] {
			t.Errorf("breaking change: %q was removed or renamed (docs/compatibility.md says how to deprecate instead)", l)
		}
	}
	for _, l := range now {
		if !had[l] {
			t.Errorf("new: %q; record it with go test -run Surface -update-surface", l)
		}
	}
}
