package srcan

import (
	"strings"
)

// Arg is one call argument: Python and Kotlin keyword arguments have a Key.
type Arg struct {
	Key  string
	Toks []Tok
}

// Call is a function, method or constructor call.
type Call struct {
	Name string // dotted name as written: rsa.GenerateKey, new SecretKeySpec
	Full string // with the first part resolved through imports
	Recv string // for x.y(...): x, the receiver variable or module
	Line int
	Args []Arg
	// Ref: the function is named, not called (Go: e := rsa.EncryptOAEP,
	// or passed as an argument); it runs wherever the value is called.
	Ref   bool
	start int // token index of the name
	end   int // token index after the closing parenthesis
}

// File is an analyzed source file.
type File struct {
	Lang    string
	Toks    []Tok
	Calls   []Call
	Imports map[string]string // local name -> qualified name
	Ints    map[string]int64  // simple integer constants
	Strs    map[string]string // simple string constants
	Vars    map[string]*Call  // variable -> the call that created it (x = Foo(...))
	dots    []string          // Go packages imported with ".": GenerateKey is rsa.GenerateKey
}

// Parse analyzes src.
func Parse(lang, src string) *File {
	f := &File{Lang: lang, Toks: Lex(lang, src), Imports: map[string]string{}, Ints: map[string]int64{}, Strs: map[string]string{}, Vars: map[string]*Call{}}
	f.imports()
	f.constants()
	f.calls()
	for i := range f.Calls {
		c := &f.Calls[i]
		c.Full = f.Resolve(c.Name)
		if j := strings.LastIndex(c.Name, "."); j > 0 {
			c.Recv = c.Name[:j]
		}
	}
	f.assignments()
	return f
}

// Resolve replaces the first part of a dotted name by what it was
// imported as: r.GenerateKey with r "crypto/rsa" is crypto/rsa.GenerateKey.
func (f *File) Resolve(name string) string {
	prefix := ""
	if strings.HasPrefix(name, "new ") {
		prefix, name = "new ", name[4:]
	}
	head, rest, _ := strings.Cut(name, ".")
	if rest == "" && f.Lang == "go" && len(f.dots) > 0 && prefix == "" {
		// import . "crypto/rsa": an unqualified name may be the
		// package's (the first standard crypto package imported so).
		for _, d := range f.dots {
			if strings.HasPrefix(d, "crypto/") || strings.HasPrefix(d, "golang.org/x/crypto/") {
				return d + "." + name
			}
		}
	}
	q, ok := f.Imports[head]
	if !ok && f.Lang == "go" && rest != "" && goStd[head] {
		// A fragment without its imports: the standard package of that name.
		q, ok = "crypto/"+head, true
	}
	if ok {
		if rest == "" {
			return prefix + q
		}
		return prefix + q + "." + rest
	}
	return prefix + name
}

// goStd are the standard crypto packages, assumed when a Go fragment uses
// one without importing anything of that name.
var goStd = map[string]bool{"rsa": true, "ecdsa": true, "ecdh": true, "ed25519": true, "elliptic": true, "dsa": true, "des": true, "rc4": true,
	"md5": true, "sha1": true, "cipher": true, "x509": true, "tls": true, "mlkem": true, "mldsa": true}

func (f *File) tok(i int) Tok {
	if i < 0 || i >= len(f.Toks) {
		return Tok{Kind: Punct}
	}
	return f.Toks[i]
}

func (f *File) is(i int, text string) bool {
	t := f.tok(i)
	return t.Kind != String && t.Text == text
}

// dotted reads a.b.c starting at i; returns the name and the index after.
func (f *File) dotted(i int) (string, int) {
	if f.tok(i).Kind != Ident {
		return "", i
	}
	parts := []string{f.Toks[i].Text}
	j := i + 1
	for f.is(j, ".") && f.tok(j+1).Kind == Ident {
		parts = append(parts, f.Toks[j+1].Text)
		j += 2
	}
	return strings.Join(parts, "."), j
}

// match returns the index of the bracket closing the one at i.
func (f *File) match(i int) int {
	open := f.Toks[i].Text
	closeB := map[string]string{"(": ")", "[": "]", "{": "}"}[open]
	depth := 0
	for j := i; j < len(f.Toks); j++ {
		t := f.Toks[j]
		if t.Kind != Punct {
			continue
		}
		switch t.Text {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			depth--
			if depth == 0 {
				_ = closeB // mismatched brackets in broken code: stop here anyway
				return j
			}
		}
	}
	return len(f.Toks)
}

// callAfter are Java/Kotlin words a call can follow; after any other
// identifier, "name(" declares a method.
var callAfter = map[string]bool{"new": true, "return": true, "throw": true, "else": true, "case": true, "yield": true, "await": true, "assert": true,
	"in": true, "is": true, "as": true, "val": false}

var keywords = map[string]bool{"if": true, "for": true, "while": true, "switch": true, "catch": true, "return": true, "func": true, "function": true,
	"def": true, "class": true, "elif": true, "with": true, "assert": true, "print": true, "not": true, "and": true, "or": true, "in": true, "lambda": true}

func (f *File) calls() {
	for i := 0; i < len(f.Toks); i++ {
		if f.Toks[i].Kind != Ident || keywords[f.Toks[i].Text] {
			continue
		}
		chained := false
		if i > 0 && f.is(i-1, ".") {
			if !(f.is(i-2, ")") || f.is(i-2, "]")) {
				continue // part of a longer dotted name, handled from its start
			}
			chained = true // a method on a call's result: new SecureRandom().nextBytes(iv)
		}
		if f.Lang == "python" && i > 0 && f.is(i-1, "def") || f.Lang == "js" && i > 0 && f.is(i-1, "function") {
			continue // a definition, not a call
		}
		name, j := f.dotted(i)
		// Java/Kotlin generics: Foo.<T>bar( is rare; type arguments on constructors are skipped.
		if f.is(j, "<") && i > 0 && f.is(i-1, "new") {
			depth := 0
			for ; j < len(f.Toks); j++ {
				if f.is(j, "<") {
					depth++
				} else if f.is(j, ">") {
					depth--
					if depth == 0 {
						j++
						break
					}
				}
			}
		}
		if !f.is(j, "(") {
			// A Go package function taken as a value: the call happens
			// through the variable, so the use is reported here.
			if f.Lang == "go" && !chained && strings.Contains(name, ".") && !f.is(j, "{") && !f.is(j, ".") && !(i > 0 && (f.is(i-1, "*") || f.is(i-1, "]") || f.is(i-1, "&"))) {
				f.Calls = append(f.Calls, Call{Name: name, Line: f.Toks[i].Line, start: i, end: j, Ref: true})
			}
			continue
		}
		if f.Lang == "java" && i > 0 && f.Toks[i-1].Kind == Ident && !callAfter[f.Toks[i-1].Text] {
			continue // a method declaration: "byte[] encrypt(" or "void run("
		}
		end := f.match(j)
		if chained {
			name = "?." + name
		}
		c := Call{Name: name, Line: f.Toks[i].Line, start: i, end: end + 1}
		if i > 0 && f.is(i-1, "new") {
			c.Name = "new " + name
			c.start = i - 1
		}
		c.Args = f.args(j+1, end)
		f.Calls = append(f.Calls, c)
	}
}

func (f *File) args(from, to int) []Arg {
	var out []Arg
	depth := 0
	start := from
	flush := func(end int) {
		if end <= start {
			return
		}
		toks := f.Toks[start:end]
		a := Arg{Toks: toks}
		if len(toks) > 2 && toks[0].Kind == Ident && toks[1].Kind == Punct && toks[1].Text == "=" {
			a.Key, a.Toks = toks[0].Text, toks[2:]
		}
		out = append(out, a)
	}
	for i := from; i < to && i < len(f.Toks); i++ {
		t := f.Toks[i]
		if t.Kind != Punct {
			continue
		}
		switch t.Text {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			depth--
		case ",":
			if depth == 0 {
				flush(i)
				start = i + 1
			}
		}
	}
	flush(to)
	return out
}

// Arg returns the argument with a keyword, else the positional one.
func (c Call) Arg(pos int, key string) []Tok {
	for _, a := range c.Args {
		if key != "" && a.Key == key {
			return a.Toks
		}
	}
	if pos >= 0 && pos < len(c.Args) && c.Args[pos].Key == "" {
		return c.Args[pos].Toks
	}
	return nil
}

// Contains reports whether token index i lies inside the call.
func (c Call) Contains(i int) bool { return i > c.start && i < c.end }

// Inside reports whether call d lies within c's arguments.
func (c Call) Inside(d Call) bool { return d.start > c.start && d.end <= c.end }

// Int evaluates an argument to an integer: a literal, or a constant.
func (f *File) Int(toks []Tok) (int64, bool) {
	if len(toks) == 1 {
		switch toks[0].Kind {
		case Number:
			return IntValue(toks[0].Text)
		case Ident:
			v, ok := f.Ints[toks[0].Text]
			return v, ok
		}
	}
	// Foo.BITS or self.BITS: a constant by its last part.
	if len(toks) >= 3 && toks[len(toks)-1].Kind == Ident && toks[len(toks)-2].Text == "." {
		v, ok := f.Ints[toks[len(toks)-1].Text]
		return v, ok
	}
	return 0, false
}

// Str evaluates an argument to a string: a literal, or a constant.
func (f *File) Str(toks []Tok) (string, bool) {
	if len(toks) == 1 {
		switch toks[0].Kind {
		case String:
			return toks[0].Text, true
		case Ident:
			v, ok := f.Strs[toks[0].Text]
			return v, ok
		}
	}
	if len(toks) >= 3 && toks[len(toks)-1].Kind == Ident && toks[len(toks)-2].Text == "." {
		v, ok := f.Strs[toks[len(toks)-1].Text]
		return v, ok
	}
	return "", false
}

// Props reads an object literal { key: value, ... } (JavaScript) or a
// keyword-argument list into a map of key -> value tokens.
func (f *File) Props(toks []Tok) map[string][]Tok {
	out := map[string][]Tok{}
	if len(toks) < 2 || toks[0].Text != "{" || toks[0].Kind != Punct {
		return out
	}
	depth := 0
	var key string
	start := -1
	for i := 1; i < len(toks); i++ {
		t := toks[i]
		if t.Kind == Punct {
			switch t.Text {
			case "(", "[", "{":
				depth++
				continue
			case ")", "]":
				depth--
				continue
			case "}":
				if depth == 0 {
					if key != "" && start >= 0 {
						out[key] = toks[start:i]
					}
					return out
				}
				depth--
				continue
			case ":":
				if depth == 0 && key == "" && i > 1 && (toks[i-1].Kind == Ident || toks[i-1].Kind == String) {
					key = toks[i-1].Text
					start = i + 1
				}
				continue
			case ",":
				if depth == 0 {
					if key != "" && start >= 0 {
						out[key] = toks[start:i]
					}
					key, start = "", -1
				}
				continue
			}
		}
	}
	return out
}

// imports records import aliases.
func (f *File) imports() {
	t := f.Toks
	for i := 0; i < len(t); i++ {
		switch f.Lang {
		case "go":
			if !f.is(i, "import") {
				continue
			}
			j := i + 1
			one := func(j int) int {
				alias := ""
				if f.tok(j).Kind == Ident || f.is(j, ".") || f.is(j, "_") {
					alias = f.tok(j).Text
					j++
				}
				if f.tok(j).Kind != String {
					return j
				}
				path := f.tok(j).Text
				if alias == "" {
					alias = path[strings.LastIndex(path, "/")+1:]
				}
				if alias == "." {
					f.dots = append(f.dots, path) // its names are used unqualified
				}
				if alias != "_" && alias != "." {
					f.Imports[alias] = path
				}
				return j + 1
			}
			if f.is(j, "(") {
				end := f.match(j)
				for k := j + 1; k < end; {
					nk := one(k)
					if nk == k {
						nk++
					}
					k = nk
				}
				i = end
			} else {
				i = one(j)
			}
		case "python":
			if f.is(i, "import") && (i == 0 || f.tok(i-1).Line != f.tok(i).Line || f.is(i-1, ";")) {
				// import a.b [as x], c
				j := i + 1
				for {
					name, k := f.dotted(j)
					if name == "" {
						break
					}
					local := strings.Split(name, ".")[0]
					target := local
					if f.is(k, "as") && f.tok(k+1).Kind == Ident {
						local, target = f.tok(k+1).Text, name
						k += 2
					}
					f.Imports[local] = target
					if !f.is(k, ",") {
						break
					}
					j = k + 1
				}
			}
			if f.is(i, "from") {
				mod, k := f.dotted(i + 1)
				for f.is(k, ".") { // relative imports
					k++
				}
				if mod == "" || !f.is(k, "import") {
					continue
				}
				j := k + 1
				paren := f.is(j, "(")
				if paren {
					j++
				}
				for f.tok(j).Kind == Ident {
					name := f.tok(j).Text
					local := name
					j++
					if f.is(j, "as") && f.tok(j+1).Kind == Ident {
						local = f.tok(j + 1).Text
						j += 2
					}
					f.Imports[local] = mod + "." + name
					if !f.is(j, ",") {
						break
					}
					j++
				}
			}
		case "js":
			// const x = require('m') / const { a, b: c } = require('m')
			if f.is(i, "require") && f.is(i+1, "(") && f.tok(i+2).Kind == String && f.is(i+3, ")") && f.is(i-1, "=") {
				mod := jsModule(f.tok(i + 2).Text)
				switch {
				case f.tok(i-2).Kind == Ident:
					f.Imports[f.tok(i-2).Text] = mod
				case f.is(i-2, "}"):
					// walk back to the matching {
					k := i - 2
					for k > 0 && !f.is(k, "{") {
						k--
					}
					f.destructure(k, i-2, mod)
				}
			}
			if f.is(i, "import") && !f.is(i+1, "(") {
				// import x from 'm' / import * as x from 'm' / import { a as b } from 'm'
				end := i + 1
				for end < len(t) && !f.is(end, "from") && f.tok(end).Kind != String {
					end++
				}
				if !f.is(end, "from") || f.tok(end+1).Kind != String {
					continue
				}
				mod := jsModule(f.tok(end + 1).Text)
				for k := i + 1; k < end; k++ {
					switch {
					case f.is(k, "*") && f.is(k+1, "as") && f.tok(k+2).Kind == Ident:
						f.Imports[f.tok(k+2).Text] = mod
						k += 2
					case f.is(k, "{"):
						close := k
						for close < end && !f.is(close, "}") {
							close++
						}
						f.destructure(k, close, mod)
						k = close
					case f.tok(k).Kind == Ident && f.tok(k).Text != "type":
						f.Imports[f.tok(k).Text] = mod
					}
				}
			}
		case "java":
			if f.is(i, "import") {
				name, k := f.dotted(i + 1)
				if name != "" && !f.is(k, ".") {
					f.Imports[name[strings.LastIndex(name, ".")+1:]] = name
				}
			}
		}
	}
}

// destructure reads { a, b: c, d as e } between open and close.
func (f *File) destructure(open, close int, mod string) {
	for k := open + 1; k < close; k++ {
		if f.tok(k).Kind != Ident {
			continue
		}
		name := f.tok(k).Text
		local := name
		if (f.is(k+1, ":") || f.is(k+1, "as")) && f.tok(k+2).Kind == Ident {
			local = f.tok(k + 2).Text
			k += 2
		}
		f.Imports[local] = mod + "." + name
	}
}

func jsModule(m string) string {
	m = strings.TrimPrefix(m, "node:")
	return m
}

// constants records names assigned exactly once to a literal.
func (f *File) constants() {
	counts := map[string]int{}
	for i := 1; i+1 < len(f.Toks); i++ {
		if !(f.is(i, "=") || f.is(i, ":=")) || f.tok(i-1).Kind != Ident {
			continue
		}
		name := f.tok(i - 1).Text
		v := f.tok(i + 1)
		// the value must end the statement: x = 1024; / x = 1024 \n
		next := f.tok(i + 2)
		ends := next.Kind == Punct && (next.Text == ";" || next.Text == ")" || next.Text == ",") || next.Line != v.Line || i+2 >= len(f.Toks)
		if f.Lang == "go" && next.Kind == Ident && next.Line == v.Line {
			ends = false
		}
		counts[name]++
		if !ends {
			continue
		}
		switch v.Kind {
		case Number:
			if n, ok := IntValue(v.Text); ok {
				f.Ints[name] = n
			}
		case String:
			f.Strs[name] = v.Text
		}
	}
	for name, c := range counts {
		if c > 1 { // reassigned: not a constant
			delete(f.Ints, name)
			delete(f.Strs, name)
		}
	}
}

// assignments records x = Call(...) for variables.
func (f *File) assignments() {
	byStart := map[int]int{}
	for i, c := range f.Calls {
		byStart[c.start] = i
	}
	for i := 1; i+1 < len(f.Toks); i++ {
		if !(f.is(i, "=") || f.is(i, ":=")) || f.tok(i-1).Kind != Ident {
			continue
		}
		if ci, ok := byStart[i+1]; ok {
			c := f.Calls[ci]
			f.Vars[f.tok(i-1).Text] = &c
		}
	}
}

// CallsOn returns the calls whose receiver is the variable v: v.initialize(...).
func (f *File) CallsOn(v, method string) []Call {
	var out []Call
	for _, c := range f.Calls {
		if c.Name == v+"."+method {
			out = append(out, c)
		}
	}
	return out
}

// Text joins tokens for messages.
func Text(toks []Tok) string {
	var b strings.Builder
	for i, t := range toks {
		if i > 0 && t.Kind != Punct && toks[i-1].Kind != Punct {
			b.WriteByte(' ')
		}
		if t.Kind == String {
			b.WriteString(`"` + t.Text + `"`)
		} else {
			b.WriteString(t.Text)
		}
	}
	return b.String()
}

// Has reports whether the tokens contain an identifier.
func Has(toks []Tok, ident string) bool {
	for _, t := range toks {
		if t.Kind == Ident && t.Text == ident {
			return true
		}
	}
	return false
}
