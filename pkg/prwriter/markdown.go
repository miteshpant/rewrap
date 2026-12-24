// SPDX-License-Identifier: FSL-1.1-ALv2

package prwriter

import (
	"strings"

	"github.com/miteshpant/rewrap/pkg/migrateagent"
)

// oneLine: plain text on one line, without control characters or hidden
// Unicode marks.
func oneLine(s string) string {
	return strings.Join(strings.Fields(migrateagent.PlainText(s)), " ")
}

var mdEscaper = strings.NewReplacer(
	`\`, `\\`, "`", "\\`", `*`, `\*`, `_`, `\_`, `[`, `\[`, `]`, `\]`, `|`, `\|`, `~`, `\~`, `!`, `\!`,
	`<`, `&lt;`, `>`, `&gt;`, `&`, `&amp;`,
)

// mdText makes text from a model or the repository safe in a pull
// request: on one line, shown as written, never as Markdown or HTML (no
// links, images, tables, headings or hidden comments), and @-mentions do
// not notify anyone.
func mdText(s string) string {
	return strings.ReplaceAll(mdEscaper.Replace(oneLine(s)), "@", "@\u2060")
}

// mdOwner is an owner from CODEOWNERS: the mention is meant, the rest is
// escaped.
func mdOwner(s string) string { return mdEscaper.Replace(oneLine(s)) }

// mdCode shows text, such as a file name, as inline code whatever
// backticks it holds (not for table cells).
func mdCode(s string) string {
	s = oneLine(s)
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
	if strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") || longest > 0 {
		return fence + " " + s + " " + fence
	}
	return fence + s + fence
}
