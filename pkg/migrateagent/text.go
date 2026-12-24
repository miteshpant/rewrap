// SPDX-License-Identifier: FSL-1.1-ALv2

package migrateagent

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// hiddenRune: a character that changes how text looks rather than what it
// says: control characters (terminal escapes), and the Unicode marks that
// reorder or hide text (bidirectional overrides, zero-width characters).
func hiddenRune(r rune) bool {
	switch {
	case r < 0x20 && r != '\n' && r != '\t', r == 0x7f, r >= 0x80 && r <= 0x9f:
		return true
	case r >= 0x200b && r <= 0x200f, r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069, r == 0xfeff, r == 0x061c:
		return true
	}
	return false
}

// PlainText removes control characters and hidden Unicode marks from
// text a model wrote, keeping new lines and tabs. Invalid UTF-8 is
// replaced.
func PlainText(s string) string {
	if !strings.ContainsFunc(s, hiddenRune) && utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	for _, r := range strings.ToValidUTF8(s, "\uFFFD") {
		if r == '\r' {
			continue
		}
		if !hiddenRune(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// TerminalSafe shows control characters and hidden Unicode marks as
// visible escapes (\x1b, \u202e), keeping new lines, tabs and Windows
// line ends, so text
// printed to a terminal cannot move the cursor, change colours or hide
// what it says.
func TerminalSafe(s string) string {
	if !strings.ContainsFunc(s, hiddenRune) && utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == '\r' && strings.HasPrefix(s[i+1:], "\n"):
			b.WriteByte('\r') // a Windows line end
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r < 0x80 && hiddenRune(r):
			fmt.Fprintf(&b, `\x%02x`, r)
		case hiddenRune(r):
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteString(s[i : i+n])
		}
		i += n
	}
	return b.String()
}

// OneLine is plain text on one line: control characters and hidden
// Unicode marks removed, runs of white space (new lines too) made one
// space.
func OneLine(s string) string {
	return strings.Join(strings.Fields(PlainText(s)), " ")
}

var mdEscaper = strings.NewReplacer(
	`\`, `\\`, "`", "\\`", `*`, `\*`, `_`, `\_`, `[`, `\[`, `]`, `\]`, `|`, `\|`, `~`, `\~`, `!`, `\!`,
	`<`, `&lt;`, `>`, `&gt;`, `&`, `&amp;`,
)

// MarkdownText makes text from a model or a repository safe in Markdown:
// on one line, shown as written, never as Markdown or HTML (no links,
// images, tables, headings or hidden comments), and @-mentions do not
// notify anyone.
func MarkdownText(s string) string {
	return strings.ReplaceAll(MarkdownMention(s), "@", "@\u2060")
}

// MarkdownMention is MarkdownText that keeps @-mentions, for owners that
// are meant to be notified.
func MarkdownMention(s string) string { return mdEscaper.Replace(OneLine(s)) }

// MarkdownCode shows text, such as a file name, as inline code whatever
// backticks it holds, on one line. In a table cell, escape | as well.
func MarkdownCode(s string) string {
	s = OneLine(s)
	longest, run := 0, 0
	for _, c := range s {
		if c == '`' {
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
	}
	fence := strings.Repeat("`", longest+1)
	if longest > 0 {
		return fence + " " + s + " " + fence
	}
	return fence + s + fence
}
