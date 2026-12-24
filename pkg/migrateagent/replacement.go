// SPDX-License-Identifier: FSL-1.1-ALv2

package migrateagent

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strings"

	"github.com/miteshpant/rewrap/pkg/srcan"
)

// Two checks on a code change, both about what replaced the classical
// algorithm rather than whether it is gone:
//
//   - pqReplacement: a classical key exchange or signature that the change
//     removed is replaced by ML-KEM or ML-DSA (SLH-DSA), not by nothing or
//     by something home-made such as a hash of the public key.
//   - goHybridSecrets: in Go, each secret a key exchange produces (ECDH,
//     ML-KEM Encapsulate or Decapsulate) is used, and in a hybrid both
//     secrets feed the same key: a hybrid that drops either half is not
//     one.

func srcanLang(p string) string {
	switch l := language(p); l {
	case "ts":
		return "js"
	default:
		return l
	}
}

func classicalKind(name string) string {
	switch {
	case strings.HasPrefix(name, "RSA-OAEP"), strings.HasPrefix(name, "ECDH"), name == "X25519", strings.HasPrefix(name, "DH"):
		return "kem"
	case strings.HasPrefix(name, "RSA-PSS"), name == "Ed25519", name == "DSA", name == srcan.GenericSignature:
		return "sig"
	case strings.HasPrefix(name, "RSA"), strings.HasPrefix(name, "ECDSA"):
		// RSA keys encrypt or sign; an EC key (reported as ECDSA where it
		// is made) serves ECDH as well.
		return "either"
	}
	return ""
}

func pqKinds(hits []srcan.Hit) (kem, sig bool) {
	for _, h := range hits {
		for _, n := range h.Names {
			switch {
			case strings.HasPrefix(n, "ML-KEM"):
				kem = true
			case strings.HasPrefix(n, "ML-DSA"), strings.HasPrefix(n, "SLH-DSA"):
				sig = true
			}
		}
	}
	return
}

func countNames(hits []srcan.Hit) map[string]int {
	m := map[string]int{}
	for _, h := range hits {
		for _, n := range h.Names {
			m[n]++
		}
	}
	return m
}

func pqReplacement(p string, before, after []byte) error {
	lang := srcanLang(p)
	if lang == "" {
		return nil
	}
	hb, ha := srcan.Analyze(lang, string(before)), srcan.Analyze(lang, string(after))
	nb, na := countNames(hb), countNames(ha)
	kemPQ, sigPQ := pqKinds(ha)
	var missing []string
	for name, n := range nb {
		if na[name] >= n {
			continue // not removed (kept as the classical half of a hybrid, or untouched)
		}
		switch classicalKind(name) {
		case "kem":
			if !kemPQ {
				missing = append(missing, name+" removed, no ML-KEM in its place")
			}
		case "sig":
			if !sigPQ {
				missing = append(missing, name+" removed, no ML-DSA or SLH-DSA in its place")
			}
		case "either":
			if !kemPQ && !sigPQ {
				missing = append(missing, name+" removed, no ML-KEM or ML-DSA in its place")
			}
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		return fmt.Errorf("the classical algorithm is gone but nothing post-quantum replaces it (%s): a home-made scheme is not a migration", strings.Join(missing, "; "))
	}
	return nil
}

// secretSource names what produces a secret in Go, by method name; the
// secret is the first result.
var secretSource = map[string]string{"ECDH": "ecdh", "Encapsulate": "mlkem", "Decapsulate": "mlkem"}

func goHybridSecrets(src []byte) error {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "x.go", src, 0)
	if err != nil {
		return nil // the build check reports it
	}
	var problems []string
	ast.Inspect(f, func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			return true
		}
		if msg := checkFuncSecrets(fn); msg != "" {
			problems = append(problems, fmt.Sprintf("%s: %s", fn.Name.Name, msg))
		}
		return false
	})
	if len(problems) > 0 {
		return fmt.Errorf("%s", strings.Join(problems, "; "))
	}
	return nil
}

// checkFuncSecrets follows each secret through the function's assignments
// (a variable assigned from an expression that mentions a tainted one is
// tainted too) and requires: no secret discarded with _, every secret
// used, and, when both kinds are present, one expression that combines
// them.
func checkFuncSecrets(fn *ast.FuncDecl) string {
	taint := map[string]map[string]bool{} // variable -> kinds it carries
	kinds := map[string]bool{}
	discarded := ""
	idents := func(e ast.Node) map[string]bool {
		m := map[string]bool{}
		ast.Inspect(e, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				m[id.Name] = true
			}
			return true
		})
		return m
	}
	carried := func(e ast.Node) map[string]bool {
		out := map[string]bool{}
		for id := range idents(e) {
			for k := range taint[id] {
				out[k] = true
			}
		}
		return out
	}
	// Sources first.
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok || len(as.Rhs) != 1 || len(as.Lhs) == 0 {
			return true
		}
		call, ok := as.Rhs[0].(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		kind, ok := secretSource[sel.Sel.Name]
		if !ok {
			return true
		}
		kinds[kind] = true
		id, ok := as.Lhs[0].(*ast.Ident)
		if !ok {
			return true
		}
		if id.Name == "_" {
			discarded = sel.Sel.Name
			return true
		}
		if taint[id.Name] == nil {
			taint[id.Name] = map[string]bool{}
		}
		taint[id.Name][kind] = true
		return true
	})
	if len(kinds) == 0 {
		return ""
	}
	if discarded != "" {
		return "the secret from " + discarded + " is discarded"
	}
	// Propagate through assignments until nothing changes.
	for changed := true; changed; {
		changed = false
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			var lhs []ast.Expr
			var rhs []ast.Expr
			switch s := n.(type) {
			case *ast.AssignStmt:
				lhs, rhs = s.Lhs, s.Rhs
			case *ast.ValueSpec:
				for _, nm := range s.Names {
					lhs = append(lhs, nm)
				}
				rhs = s.Values
			default:
				return true
			}
			c := map[string]bool{}
			for _, r := range rhs {
				for k := range carried(r) {
					c[k] = true
				}
			}
			for _, l := range lhs {
				id, ok := l.(*ast.Ident)
				if !ok || id.Name == "_" {
					// x.field = secret, buf[i] = secret: the root variable carries it.
					if ok {
						continue
					}
					if root := rootIdent(l); root != "" {
						id = &ast.Ident{Name: root}
					} else {
						continue
					}
				}
				for k := range c {
					if taint[id.Name] == nil {
						taint[id.Name] = map[string]bool{}
					}
					if !taint[id.Name][k] {
						taint[id.Name][k] = true
						changed = true
					}
				}
			}
			return true
		})
	}
	// Every secret is used past its own assignment: in a call, a return
	// or a composite.
	used := map[string]bool{}
	combined := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		var parts []ast.Expr
		switch s := n.(type) {
		case *ast.CallExpr:
			if sel, ok := s.Fun.(*ast.SelectorExpr); ok {
				if _, src := secretSource[sel.Sel.Name]; src {
					return true
				}
			}
			parts = append(parts, s.Args...)
			if sel, ok := s.Fun.(*ast.SelectorExpr); ok {
				parts = append(parts, sel.X) // h.Write(secret) on a hash fed elsewhere
			}
		case *ast.ReturnStmt:
			parts = s.Results
		case *ast.CompositeLit:
			parts = s.Elts
		case *ast.BinaryExpr:
			parts = []ast.Expr{s.X, s.Y}
		default:
			return true
		}
		all := map[string]bool{}
		for _, p := range parts {
			for k := range carried(p) {
				used[k] = true
				all[k] = true
			}
		}
		_, isReturn := n.(*ast.ReturnStmt)
		if all["ecdh"] && all["mlkem"] && !isReturn {
			combined = true // in one call (append, a KDF) or one expression
		}
		return true
	})
	for k := range kinds {
		if !used[k] {
			return "the " + map[string]string{"ecdh": "X25519/ECDH", "mlkem": "ML-KEM"}[k] + " secret is never used"
		}
	}
	if kinds["ecdh"] && kinds["mlkem"] && !combined {
		return "the X25519 and ML-KEM secrets never meet: a hybrid key is derived from both"
	}
	return ""
}

func rootIdent(e ast.Expr) string {
	for {
		switch x := e.(type) {
		case *ast.Ident:
			return x.Name
		case *ast.SelectorExpr:
			e = x.X
		case *ast.IndexExpr:
			e = x.X
		case *ast.StarExpr:
			e = x.X
		case *ast.SliceExpr:
			e = x.X
		default:
			return ""
		}
	}
}

// ReplacementProblems runs both checks on a code file (for the
// benchmark, which verifies on its own).
func ReplacementProblems(p string, before, after []byte) error {
	if err := pqReplacement(p, before, after); err != nil {
		return err
	}
	if strings.HasSuffix(p, ".go") {
		return goHybridSecrets(after)
	}
	return nil
}
