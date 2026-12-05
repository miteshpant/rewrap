package misuse

import (
	"bytes"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"sort"
	"strconv"
)

// Fixable lists the rules Fix rewrites. Each fix keeps the same function
// signature, so the result compiles wherever the original did; other rules
// need a human decision and are only reported.
var Fixable = map[string]string{
	"go-math-rand-secret": "math/rand.Read becomes crypto/rand.Read (same signature)",
	"go-tls-old-version":  "tls.VersionTLS10/11 becomes tls.VersionTLS12",
}

type edit struct {
	start, end int
	text       string
}

// Fix rewrites the fixable findings in a file and returns the new source and
// the findings it fixed. The source is unchanged when nothing applies.
func Fix(name string, src []byte) ([]byte, []Finding, error) {
	findings, err := CheckFile(name, src)
	if err != nil {
		return nil, nil, err
	}
	want := map[int]map[string]bool{}
	for _, f := range findings {
		if _, ok := Fixable[f.Rule]; ok {
			if want[f.Line] == nil {
				want[f.Line] = map[string]bool{}
			}
			want[f.Line][f.Rule] = true
		}
	}
	if len(want) == 0 {
		return src, nil, nil
	}
	fset := token.NewFileSet()
	af, err := parser.ParseFile(fset, name, src, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		return nil, nil, err
	}
	off := func(p token.Pos) int { return fset.Position(p).Offset }
	line := func(n ast.Node) int { return fset.Position(n.Pos()).Line }

	var mathName, cryptoName string
	var mathImport *ast.ImportSpec
	for _, im := range af.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		local := ""
		if im.Name != nil {
			local = im.Name.Name
		}
		switch p {
		case "math/rand":
			mathName, mathImport = orName(local, "rand"), im
		case "crypto/rand":
			cryptoName = orName(local, "rand")
		}
	}
	var edits []edit
	var fixed []Finding
	var readCalls []*ast.SelectorExpr
	mathUses := 0
	ast.Inspect(af, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectorExpr:
			id, ok := x.X.(*ast.Ident)
			if !ok {
				return true
			}
			if mathName != "" && id.Name == mathName {
				mathUses++
			}
			if id.Name == mathName && x.Sel.Name == "Read" && want[line(x)]["go-math-rand-secret"] {
				readCalls = append(readCalls, x)
			}
			if (x.Sel.Name == "VersionTLS10" || x.Sel.Name == "VersionTLS11" || x.Sel.Name == "VersionSSL30") && want[line(x)]["go-tls-old-version"] {
				edits = append(edits, edit{off(x.Sel.Pos()), off(x.Sel.End()), "VersionTLS12"})
				fixed = append(fixed, Finding{Rule: "go-tls-old-version", File: name, Line: line(x)})
			}
		}
		return true
	})
	if len(readCalls) > 0 {
		switch {
		case cryptoName != "":
			for _, c := range readCalls {
				edits = append(edits, edit{off(c.X.Pos()), off(c.X.End()), cryptoName})
			}
		case mathUses == len(readCalls):
			// math/rand is used only for these reads: switch the import.
			edits = append(edits, edit{off(mathImport.Path.Pos()), off(mathImport.Path.End()), `"crypto/rand"`})
		default:
			name := "crand"
			edits = append(edits, edit{off(mathImport.Pos()), off(mathImport.Pos()), name + ` "crypto/rand"` + "\n"})
			for _, c := range readCalls {
				edits = append(edits, edit{off(c.X.Pos()), off(c.X.End()), name})
			}
			if af.Imports[0] == mathImport && !importBlock(src, off(mathImport.Pos())) {
				// single-line import "math/rand": make it a block
				edits[len(edits)-1-len(readCalls)] = edit{off(af.Decls[0].Pos()), off(af.Decls[0].End()),
					"import (\n" + name + ` "crypto/rand"` + "\n" + string(src[off(mathImport.Pos()):off(mathImport.End())]) + "\n)"}
			}
		}
		for _, c := range readCalls {
			fixed = append(fixed, Finding{Rule: "go-math-rand-secret", File: name, Line: line(c)})
		}
	}
	sort.Slice(edits, func(i, j int) bool { return edits[i].start > edits[j].start })
	out := append([]byte(nil), src...)
	for _, e := range edits {
		out = append(out[:e.start], append([]byte(e.text), out[e.end:]...)...)
	}
	formatted, err := format.Source(out)
	if err != nil {
		return nil, nil, err
	}
	return formatted, fixed, nil
}

func orName(local, def string) string {
	if local != "" {
		return local
	}
	return def
}

// importBlock reports whether the import at offset sits inside "import (".
func importBlock(src []byte, at int) bool {
	before := bytes.TrimRight(src[:at], " \t\n")
	return bytes.HasSuffix(before, []byte("(")) || !bytes.HasSuffix(bytes.TrimRight(before, " \t"), []byte("import"))
}
