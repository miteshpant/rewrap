// SPDX-License-Identifier: FSL-1.1-ALv2

package agentwatch

import (
	"encoding/json"
	"errors"
	"strings"
)

// A small TOML reader for Codex's config.toml: tables ([a.b], with bare,
// "quoted" or 'literal' names), dotted keys (a.b.c = 1), strings (basic,
// literal and multi-line), arrays and inline tables ({ k = "v" }), in any
// combination. Numbers, booleans and dates are kept as their text. Arrays
// of tables ([[x]]) are skipped. It is enough to read what an agent's
// settings say without linking a TOML library.

type tomlParser struct {
	s   string
	i   int
	err error
}

// parseTOML reads a TOML document into nested maps. On a syntax error it
// returns what it read before it, and the error.
func parseTOML(b []byte) (map[string]any, error) {
	p := &tomlParser{s: strings.ReplaceAll(string(b), "\r\n", "\n")}
	root := map[string]any{}
	cur := root
	for {
		p.skipSpaceLines()
		if p.i >= len(p.s) {
			return root, nil
		}
		if strings.HasPrefix(p.s[p.i:], "[[") {
			// An array of tables: not used by the settings read here.
			p.skipLine()
			cur = map[string]any{}
			continue
		}
		if p.s[p.i] == '[' {
			p.i++
			keys := p.keyPath()
			p.skipSpace()
			if p.err != nil || p.i >= len(p.s) || p.s[p.i] != ']' {
				return root, p.fail("a table name")
			}
			p.i++
			p.skipLine()
			cur = table(root, keys)
			continue
		}
		keys := p.keyPath()
		p.skipSpace()
		if p.err != nil || p.i >= len(p.s) || p.s[p.i] != '=' || len(keys) == 0 {
			return root, p.fail("key = value")
		}
		p.i++
		p.skipSpace()
		v := p.value()
		if p.err != nil {
			return root, p.err
		}
		table(cur, keys[:len(keys)-1])[keys[len(keys)-1]] = v
		p.skipLine()
	}
}

func (p *tomlParser) fail(what string) error {
	if p.err == nil {
		line := 1 + strings.Count(p.s[:min(p.i, len(p.s))], "\n")
		p.err = errors.New("not valid TOML: expected " + what + " on line " + itoa(line))
	}
	return p.err
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// table returns the table at keys under t, creating it.
func table(t map[string]any, keys []string) map[string]any {
	for _, k := range keys {
		next, ok := t[k].(map[string]any)
		if !ok {
			next = map[string]any{}
			t[k] = next
		}
		t = next
	}
	return t
}

func (p *tomlParser) skipSpace() {
	for p.i < len(p.s) && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
		p.i++
	}
}

// skipSpaceLines skips blank lines, spaces and comments.
func (p *tomlParser) skipSpaceLines() {
	for p.i < len(p.s) {
		switch p.s[p.i] {
		case ' ', '\t', '\n', '\r':
			p.i++
		case '#':
			p.skipLine()
		default:
			return
		}
	}
}

func (p *tomlParser) skipLine() {
	for p.i < len(p.s) && p.s[p.i] != '\n' {
		p.i++
	}
}

// keyPath reads a.b."c.d".'e'.
func (p *tomlParser) keyPath() []string {
	var keys []string
	for {
		p.skipSpace()
		if p.i >= len(p.s) {
			p.fail("a key")
			return keys
		}
		var k string
		switch p.s[p.i] {
		case '"':
			k = p.basicString()
		case '\'':
			k = p.literalString()
		default:
			j := p.i
			for p.i < len(p.s) && (isBare(p.s[p.i])) {
				p.i++
			}
			if j == p.i {
				p.fail("a key")
				return keys
			}
			k = p.s[j:p.i]
		}
		keys = append(keys, k)
		p.skipSpace()
		if p.i < len(p.s) && p.s[p.i] == '.' {
			p.i++
			continue
		}
		return keys
	}
}

func isBare(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}

func (p *tomlParser) value() any {
	if p.i >= len(p.s) {
		p.fail("a value")
		return nil
	}
	switch c := p.s[p.i]; {
	case strings.HasPrefix(p.s[p.i:], `"""`):
		return p.multiline(`"""`)
	case strings.HasPrefix(p.s[p.i:], `'''`):
		return p.multiline(`'''`)
	case c == '"':
		return p.basicString()
	case c == '\'':
		return p.literalString()
	case c == '[':
		p.i++
		var out []any
		for {
			p.skipSpaceLines()
			if p.i >= len(p.s) {
				p.fail("]")
				return out
			}
			if p.s[p.i] == ']' {
				p.i++
				return out
			}
			out = append(out, p.value())
			if p.err != nil {
				return out
			}
			p.skipSpaceLines()
			if p.i < len(p.s) && p.s[p.i] == ',' {
				p.i++
			}
		}
	case c == '{':
		p.i++
		t := map[string]any{}
		for {
			p.skipSpaceLines()
			if p.i >= len(p.s) {
				p.fail("}")
				return t
			}
			if p.s[p.i] == '}' {
				p.i++
				return t
			}
			keys := p.keyPath()
			p.skipSpace()
			if p.err != nil || p.i >= len(p.s) || p.s[p.i] != '=' || len(keys) == 0 {
				p.fail("key = value")
				return t
			}
			p.i++
			p.skipSpace()
			v := p.value()
			if p.err != nil {
				return t
			}
			table(t, keys[:len(keys)-1])[keys[len(keys)-1]] = v
			p.skipSpaceLines()
			if p.i < len(p.s) && p.s[p.i] == ',' {
				p.i++
			}
		}
	default:
		// A number, boolean or date: its text, up to a separator.
		j := p.i
		for p.i < len(p.s) && !strings.ContainsRune(",]}\n#", rune(p.s[p.i])) {
			p.i++
		}
		return strings.TrimSpace(p.s[j:p.i])
	}
}

func (p *tomlParser) basicString() string {
	p.i++ // "
	var b strings.Builder
	for p.i < len(p.s) {
		c := p.s[p.i]
		switch {
		case c == '"':
			p.i++
			return b.String()
		case c == '\n':
			p.fail(`a closing "`)
			return b.String()
		case c == '\\' && p.i+1 < len(p.s):
			p.i++
			switch e := p.s[p.i]; e {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			case 'u', 'U':
				n := 4
				if e == 'U' {
					n = 8
				}
				var r rune
				if p.i+n < len(p.s) {
					var x int
					for _, h := range p.s[p.i+1 : p.i+1+n] {
						x <<= 4
						switch {
						case h >= '0' && h <= '9':
							x |= int(h - '0')
						case h >= 'a' && h <= 'f':
							x |= int(h-'a') + 10
						case h >= 'A' && h <= 'F':
							x |= int(h-'A') + 10
						}
					}
					r = rune(x)
					p.i += n
				}
				b.WriteRune(r)
			default:
				b.WriteByte(e)
			}
			p.i++
		default:
			b.WriteByte(c)
			p.i++
		}
	}
	p.fail(`a closing "`)
	return b.String()
}

func (p *tomlParser) literalString() string {
	p.i++ // '
	j := strings.IndexAny(p.s[p.i:], "'\n")
	if j < 0 || p.s[p.i+j] != '\'' {
		p.fail("a closing '")
		p.i = len(p.s)
		return ""
	}
	v := p.s[p.i : p.i+j]
	p.i += j + 1
	return v
}

func (p *tomlParser) multiline(q string) string {
	p.i += 3
	j := strings.Index(p.s[p.i:], q)
	if j < 0 {
		p.fail("a closing " + q)
		p.i = len(p.s)
		return ""
	}
	v := strings.TrimPrefix(p.s[p.i:p.i+j], "\n")
	p.i += j + 3
	return v
}

// tomlFlat writes a parsed document as dotted keys ("a.b.c") with string
// values; arrays are written as JSON lists. Keys that hold a dot are
// written quoted, as in the file.
func tomlFlat(t map[string]any, prefix string, out map[string]string) {
	for k, v := range t {
		if strings.ContainsAny(k, ". ") {
			k = `"` + k + `"`
		}
		key := k
		if prefix != "" {
			key = prefix + "." + k
		}
		switch x := v.(type) {
		case map[string]any:
			tomlFlat(x, key, out)
		case []any:
			b, _ := json.Marshal(x)
			out[key] = string(b)
		case string:
			out[key] = x
		}
	}
}

// tomlStr returns t[k] as a string ("" when it is not one).
func tomlStr(t map[string]any, k string) string {
	s, _ := t[k].(string)
	return s
}
