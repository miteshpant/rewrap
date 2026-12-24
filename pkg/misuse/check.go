package misuse

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/miteshpant/rewrap/pkg/algo"
)

// Finding is one misuse in a source file.
type Finding struct {
	Rule    string `json:"rule"`
	File    string `json:"file"`
	Line    int    `json:"line"`
	Column  int    `json:"column"`
	Message string `json:"message"`
	// Risk, when set, overrides the rule's: a fixed nonce for an AEAD
	// (GCM) is critical in every language, a fixed CBC IV high.
	Risk algo.Risk `json:"risk,omitempty"`
}

type file struct {
	fset    *token.FileSet
	name    string
	imports map[string]string // local name -> import path
	pkgVars map[string]ast.Expr
	consts  map[string]ast.Expr
	out     []Finding
	seen    map[string]bool
	ignore  map[int][]string // line -> suppressed rules
}

// ignoreRe matches suppression comments: //rewrap:ignore <rule> <reason>
var ignoreRe = regexp.MustCompile(`^//\s*rewrap:ignore\s+([a-z0-9-]+)`)

func (f *file) suppressed(rule string, line int) bool {
	for _, l := range []int{line, line - 1} {
		for _, r := range f.ignore[l] {
			if r == rule {
				return true
			}
		}
	}
	return false
}

// CheckFile analyzes one Go source file.
func CheckFile(name string, src []byte) ([]Finding, error) {
	fset := token.NewFileSet()
	af, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution|parser.ParseComments)
	if err != nil {
		return nil, err
	}
	f := &file{fset: fset, name: name, imports: map[string]string{}, pkgVars: map[string]ast.Expr{}, consts: map[string]ast.Expr{}, seen: map[string]bool{},
		ignore: map[int][]string{}}
	for _, cg := range af.Comments {
		for _, c := range cg.List {
			if m := ignoreRe.FindStringSubmatch(c.Text); m != nil {
				line := fset.Position(c.Pos()).Line
				f.ignore[line] = append(f.ignore[line], m[1])
			}
		}
	}
	for _, im := range af.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		local := path.Base(p)
		if regexp.MustCompile(`^v\d+$`).MatchString(local) {
			local = path.Base(path.Dir(p))
		}
		if im.Name != nil {
			local = im.Name.Name
		}
		f.imports[local] = p
	}
	for _, d := range af.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, sp := range gd.Specs {
			vs, ok := sp.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, n := range vs.Names {
				var e ast.Expr
				switch {
				case i < len(vs.Values):
					e = vs.Values[i]
				case len(vs.Values) == 0 && vs.Type != nil:
					e = vs.Type // zero value
				}
				if e == nil {
					continue
				}
				if gd.Tok == token.CONST {
					f.consts[n.Name] = e
				} else {
					f.pkgVars[n.Name] = e
				}
			}
		}
	}
	var pkgLevel []ast.Stmt
	for _, d := range af.Decls {
		switch x := d.(type) {
		case *ast.FuncDecl:
			if x.Body != nil {
				f.function(x.Body)
			}
		case *ast.GenDecl:
			if x.Tok == token.VAR {
				pkgLevel = append(pkgLevel, &ast.DeclStmt{Decl: x})
			}
		}
	}
	if len(pkgLevel) > 0 {
		f.function(&ast.BlockStmt{List: pkgLevel})
	}
	sort.Slice(f.out, func(i, j int) bool {
		if f.out[i].Line != f.out[j].Line {
			return f.out[i].Line < f.out[j].Line
		}
		return f.out[i].Rule < f.out[j].Rule
	})
	return f.out, nil
}

func (f *file) report(rule string, n ast.Node, detail string) {
	pos := f.fset.Position(n.Pos())
	key := rule + ":" + strconv.Itoa(pos.Line)
	if f.seen[key] || f.suppressed(rule, pos.Line) {
		return
	}
	f.seen[key] = true
	r, _ := RuleByID(rule)
	msg := r.Title
	if detail != "" {
		msg += ": " + detail
	}
	f.out = append(f.out, Finding{Rule: rule, File: f.name, Line: pos.Line, Column: pos.Column, Message: msg})
}

// pkgFunc returns the import path and name of a call like aes.NewCipher.
func (f *file) pkgFunc(call *ast.CallExpr) (string, string) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return "", ""
	}
	if id, ok := sel.X.(*ast.Ident); ok {
		if p, ok := f.imports[id.Name]; ok {
			return p, sel.Sel.Name
		}
	}
	// pkg.Var.Method, for example base64.StdEncoding.DecodeString
	if inner, ok := sel.X.(*ast.SelectorExpr); ok {
		if id, ok := inner.X.(*ast.Ident); ok {
			if p, ok := f.imports[id.Name]; ok {
				return p, inner.Sel.Name + "." + sel.Sel.Name
			}
		}
	}
	return "", ""
}

// method returns the receiver identifier and method name of x.M(...) when x
// is not an imported package.
func (f *file) method(call *ast.CallExpr) (*ast.Ident, string) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return nil, ""
	}
	id, ok := sel.X.(*ast.Ident)
	if ok {
		if _, isPkg := f.imports[id.Name]; isPkg {
			return nil, ""
		}
	}
	return id, sel.Sel.Name
}

// scope is the data-flow state of one function.
type scope struct {
	f       *file
	origins map[string]ast.Expr
	written map[string]bool
}

func root(e ast.Expr) *ast.Ident {
	for {
		switch x := e.(type) {
		case *ast.Ident:
			return x
		case *ast.SliceExpr:
			e = x.X
		case *ast.IndexExpr:
			e = x.X
		case *ast.ParenExpr:
			e = x.X
		case *ast.UnaryExpr:
			e = x.X
		case *ast.StarExpr:
			e = x.X
		default:
			return nil
		}
	}
}

// Calls that read their arguments without filling them.
var readers = map[string]bool{
	"Seal": true, "Open": true, "NewCBCEncrypter": true, "NewCBCDecrypter": true, "NewCTR": true, "NewOFB": true,
	"NewCFBEncrypter": true, "NewCFBDecrypter": true, "NewCipher": true, "NewTripleDESCipher": true, "New": true, "NewX": true,
	"NewGCM": true, "Key": true, "IDKey": true, "len": true, "cap": true, "string": true, "EncodeToString": true,
	"Sum256": true, "Encrypt": true, "Decrypt": true, "CryptBlocks": true, "XORKeyStream": true, "Sum512": true, "Sum": true, "Equal": true, "ConstantTimeCompare": true,
	"DecodeString": true, "Println": true, "Printf": true, "Sprintf": true, "Errorf": true,
}

func callName(c *ast.CallExpr) string {
	switch fn := c.Fun.(type) {
	case *ast.Ident:
		return fn.Name
	case *ast.SelectorExpr:
		return fn.Sel.Name
	}
	return ""
}

func (f *file) function(body *ast.BlockStmt) {
	s := &scope{f: f, origins: map[string]ast.Expr{}, written: map[string]bool{}}
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			for i, l := range x.Lhs {
				if id, ok := l.(*ast.Ident); ok {
					switch {
					case len(x.Rhs) == len(x.Lhs):
						s.origins[id.Name] = x.Rhs[i]
					case len(x.Rhs) == 1 && i == 0:
						s.origins[id.Name] = x.Rhs[0] // first result of a call
					default:
						s.origins[id.Name] = &ast.BadExpr{} // unknown
					}
				} else if r := root(l); r != nil {
					s.written[r.Name] = true // nonce[i] = ...
				}
			}
		case *ast.ValueSpec:
			for i, id := range x.Names {
				switch {
				case i < len(x.Values):
					s.origins[id.Name] = x.Values[i]
				case len(x.Values) == 0 && x.Type != nil:
					s.origins[id.Name] = x.Type
				}
			}
		case *ast.CallExpr:
			args := x.Args
			if callName(x) == "append" && len(args) > 0 {
				// append writes only into its first argument's array:
				// append(header, nonce...) reads the nonce.
				args = args[:1]
			}
			if !readers[callName(x)] {
				for _, a := range args {
					if r := root(a); r != nil {
						s.written[r.Name] = true
					}
				}
			}
		}
		return true
	})
	s.rules(body)
}

// static reports whether an expression is a constant, a literal, or a
// zero-filled buffer that nothing fills in.
func (s *scope) static(e ast.Expr, depth int) bool {
	if depth > 8 {
		return false
	}
	switch x := e.(type) {
	case *ast.BasicLit:
		return x.Kind == token.STRING
	case *ast.CompositeLit:
		_, isArr := x.Type.(*ast.ArrayType)
		return isArr
	case *ast.ArrayType:
		return x.Len != nil // var nonce [12]byte
	case *ast.ParenExpr:
		return s.static(x.X, depth+1)
	case *ast.SliceExpr:
		return s.static(x.X, depth+1)
	case *ast.CallExpr:
		if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "make" {
			return true
		}
		if _, ok := x.Fun.(*ast.ArrayType); ok && len(x.Args) == 1 { // []byte("...")
			return s.static(x.Args[0], depth+1)
		}
		p, name := s.f.pkgFunc(x)
		if (p == "encoding/hex" && name == "DecodeString") || (p == "encoding/base64" && strings.HasSuffix(name, "DecodeString")) {
			return len(x.Args) == 1 && s.static(x.Args[0], depth+1)
		}
		return false
	case *ast.Ident:
		if _, local := s.origins[x.Name]; !local {
			if c, ok := s.f.consts[x.Name]; ok {
				return s.static(c, depth+1) // constants cannot be written
			}
		}
		if s.written[x.Name] {
			return false
		}
		if o, ok := s.origins[x.Name]; ok {
			return s.static(o, depth+1)
		}
		if v, ok := s.f.pkgVars[x.Name]; ok {
			return s.static(v, depth+1)
		}
	}
	return false
}

// intValue evaluates integer constant expressions such as 1<<17 or 64*1024.
func (s *scope) intValue(e ast.Expr, depth int) (int64, bool) {
	if depth > 8 {
		return 0, false
	}
	switch x := e.(type) {
	case *ast.BasicLit:
		if x.Kind == token.INT {
			v, err := strconv.ParseInt(strings.ReplaceAll(x.Value, "_", ""), 0, 64)
			return v, err == nil
		}
	case *ast.ParenExpr:
		return s.intValue(x.X, depth+1)
	case *ast.Ident:
		if c, ok := s.f.consts[x.Name]; ok {
			return s.intValue(c, depth+1)
		}
		if o, ok := s.origins[x.Name]; ok && !s.written[x.Name] {
			return s.intValue(o, depth+1)
		}
	case *ast.BinaryExpr:
		a, ok1 := s.intValue(x.X, depth+1)
		b, ok2 := s.intValue(x.Y, depth+1)
		if !ok1 || !ok2 {
			return 0, false
		}
		switch x.Op {
		case token.MUL:
			return a * b, true
		case token.SHL:
			return a << uint(b), true
		case token.ADD:
			return a + b, true
		}
	}
	return 0, false
}

// words splits an identifier into lowercase words (camelCase, snake_case).
func words(name string) []string {
	var out []string
	cur := []rune{}
	flush := func() {
		if len(cur) > 0 {
			out = append(out, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	rs := []rune(name)
	for i, r := range rs {
		switch {
		case r == '_' || unicode.IsDigit(r):
			flush()
		case unicode.IsUpper(r) && i > 0 && (unicode.IsLower(rs[i-1]) || (i+1 < len(rs) && unicode.IsLower(rs[i+1]))):
			flush()
			cur = append(cur, r)
		default:
			cur = append(cur, r)
		}
	}
	flush()
	return out
}

var secretWords = map[string]bool{"key": true, "secret": true, "token": true, "nonce": true, "iv": true, "salt": true,
	"password": true, "passwd": true, "pass": true, "otp": true, "pin": true, "session": true, "csrf": true, "apikey": true}

func secretName(name string) bool {
	for _, w := range words(name) {
		if secretWords[w] {
			return true
		}
	}
	return false
}

func passwordName(name string) bool {
	for _, w := range words(name) {
		if w == "password" || w == "passwd" || w == "pass" || w == "pwd" || w == "passphrase" {
			return true
		}
	}
	return false
}

func isMathRand(p string) bool { return p == "math/rand" || p == "math/rand/v2" }
