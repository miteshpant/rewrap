// Package srcan analyzes source code with its syntax rather than with
// text patterns: comments and string contents are never mistaken for
// code, calls are found with their arguments, import aliases are
// resolved, and simple constants are followed, so key sizes, curves and
// cipher modes are read from the code (rsa.GenerateKey(r, bits) with
// const bits = 1024 is RSA-1024).
//
// Go is lexed with Go's own scanner; Python, Java (and Kotlin) and
// JavaScript (and TypeScript) with a tokenizer that knows each language's
// comments and string forms. It does not type-check: a call is recognized
// by its (resolved) name, which is what makes it fast enough to run on
// every source file a scan meets.
package srcan

import (
	"go/scanner"
	"go/token"
	"strconv"
	"strings"
)

// Kind is a token kind.
type Kind int

// Token kinds.
const (
	Ident Kind = iota
	Number
	String
	Punct
)

// Tok is one token.
type Tok struct {
	Kind   Kind
	Text   string // identifier, punctuation, number, or a string's content
	Prefix string // string prefix (Python b, r, f; "`" for Go raw and JS template strings)
	Line   int
}

// Lex tokenizes src for a language: go, python, java or js.
func Lex(lang, src string) []Tok {
	if lang == "go" {
		return lexGo(src)
	}
	return lexC(lang, src)
}

func lexGo(src string) []Tok {
	var s scanner.Scanner
	fset := token.NewFileSet()
	f := fset.AddFile("", fset.Base(), len(src))
	s.Init(f, []byte(src), nil, 0) // comments skipped, errors ignored
	var out []Tok
	for {
		pos, tok, lit := s.Scan()
		if tok == token.EOF {
			return out
		}
		line := fset.Position(pos).Line
		switch tok {
		case token.IDENT:
			out = append(out, Tok{Kind: Ident, Text: lit, Line: line})
		case token.INT, token.FLOAT, token.IMAG:
			out = append(out, Tok{Kind: Number, Text: lit, Line: line})
		case token.STRING, token.CHAR:
			t := Tok{Kind: String, Line: line}
			if strings.HasPrefix(lit, "`") {
				t.Prefix = "`"
				t.Text = strings.Trim(lit, "`")
			} else if u, err := strconv.Unquote(lit); err == nil {
				t.Text = u
			} else {
				t.Text = strings.Trim(lit, `"'`)
			}
			out = append(out, t)
		case token.SEMICOLON:
			if lit == "\n" {
				continue // inserted at line ends
			}
			out = append(out, Tok{Kind: Punct, Text: ";", Line: line})
		default:
			if tok.IsKeyword() {
				out = append(out, Tok{Kind: Ident, Text: tok.String(), Line: line})
			} else {
				out = append(out, Tok{Kind: Punct, Text: tok.String(), Line: line})
			}
		}
	}
}

var multiPunct = []string{"===", "!==", "**=", "...", "==", "!=", "<=", ">=", "=>", "->", "::", ":=", "&&", "||", "+=", "-=", "*=", "/=", "**", "++", "--", "<<", ">>"}

func isIdentStart(c byte) bool {
	return c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

func isIdentPart(c byte) bool { return isIdentStart(c) || c >= '0' && c <= '9' }

// lexC tokenizes Python, Java/Kotlin and JavaScript/TypeScript.
func lexC(lang, src string) []Tok {
	var out []Tok
	line := 1
	i := 0
	n := len(src)
	slashComments := lang != "python"
	for i < n {
		c := src[i]
		switch {
		case c == '\n':
			line++
			i++
			continue
		case c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\\' && lang == "python":
			i++
			continue
		case lang == "python" && c == '#':
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		case slashComments && c == '/' && i+1 < n && src[i+1] == '/':
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		case slashComments && c == '/' && i+1 < n && src[i+1] == '*':
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				end = n - i - 2
			}
			line += strings.Count(src[i:i+2+end], "\n")
			i += 2 + end + 2
			continue
		}
		start := line
		// Strings, with Python's prefixes.
		prefix := ""
		j := i
		if lang == "python" && isIdentStart(c) {
			k := i
			for k < n && k-i < 3 && strings.ContainsRune("rRbBuUfF", rune(src[k])) {
				k++
			}
			if k < n && k > i && (src[k] == '"' || src[k] == '\'') {
				prefix = strings.ToLower(src[i:k])
				j = k
			}
		}
		if q := src[j]; q == '"' || q == '\'' || q == '`' && lang == "js" {
			text, end := readString(lang, src, j, prefix)
			if q == '`' {
				prefix = "`"
			}
			line += strings.Count(src[i:end], "\n")
			out = append(out, Tok{Kind: String, Text: text, Prefix: prefix, Line: start})
			i = end
			continue
		}
		switch {
		case isIdentStart(c):
			j := i
			for j < n && isIdentPart(src[j]) {
				j++
			}
			out = append(out, Tok{Kind: Ident, Text: src[i:j], Line: line})
			i = j
		case c >= '0' && c <= '9' || c == '.' && i+1 < n && src[i+1] >= '0' && src[i+1] <= '9':
			j := i
			for j < n && (isIdentPart(src[j]) || src[j] == '.') {
				j++
			}
			out = append(out, Tok{Kind: Number, Text: src[i:j], Line: line})
			i = j
		default:
			p := string(c)
			for _, m := range multiPunct {
				if strings.HasPrefix(src[i:], m) {
					p = m
					break
				}
			}
			out = append(out, Tok{Kind: Punct, Text: p, Line: line})
			i += len(p)
		}
	}
	return out
}

// readString reads a string literal starting at src[i] (the quote) and
// returns its content (escapes kept as written, except \" and \') and the
// index after it.
func readString(lang, src string, i int, prefix string) (string, int) {
	q := src[i]
	n := len(src)
	triple := (lang == "python" || lang == "java" && q == '"') && strings.HasPrefix(src[i:], strings.Repeat(string(q), 3))
	if triple {
		delim := strings.Repeat(string(q), 3)
		end := strings.Index(src[i+3:], delim)
		if end < 0 {
			return src[i+3:], n
		}
		return src[i+3 : i+3+end], i + 3 + end + 3
	}
	raw := strings.Contains(prefix, "r")
	var b strings.Builder
	j := i + 1
	for j < n {
		c := src[j]
		if c == '\\' && j+1 < n && !(raw && src[j+1] != q) {
			if src[j+1] == q || src[j+1] == '\\' {
				b.WriteByte(src[j+1])
			} else {
				b.WriteByte(c)
				b.WriteByte(src[j+1])
			}
			j += 2
			continue
		}
		if c == q {
			return b.String(), j + 1
		}
		if c == '\n' && q != '`' && lang != "python" {
			return b.String(), j // unterminated: stop at the line end
		}
		b.WriteByte(c)
		j++
	}
	return b.String(), n
}

// IntValue parses a number token (decimal, hex, with _ separators and
// Java/Kotlin L suffixes).
func IntValue(s string) (int64, bool) {
	s = strings.ReplaceAll(strings.TrimRight(s, "lLuU"), "_", "")
	v, err := strconv.ParseInt(s, 0, 64)
	return v, err == nil
}
