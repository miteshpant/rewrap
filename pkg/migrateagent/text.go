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
