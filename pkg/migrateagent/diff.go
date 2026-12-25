// SPDX-License-Identifier: FSL-1.1-ALv2

package migrateagent

import (
	"fmt"
	"strings"
)

// UnifiedDiff returns a unified diff of two versions of a file (3 lines
// of context), or "" when they are equal.
func UnifiedDiff(path string, a, b []byte) string {
	if string(a) == string(b) {
		return ""
	}
	x, y := splitLines(string(a)), splitLines(string(b))
	ops := diffOps(x, y)
	var out strings.Builder
	fmt.Fprintf(&out, "--- a/%s\n+++ b/%s\n", path, path)
	const ctx = 3
	for i := 0; i < len(ops); {
		if ops[i].kind == ' ' {
			i++
			continue
		}
		// A hunk: from ctx lines before this change to ctx lines after
		// the last change that is within 2*ctx of the next.
		start := max(i-ctx, 0)
		end := i
		for end < len(ops) {
			if ops[end].kind != ' ' {
				end++
				continue
			}
			run := end
			for run < len(ops) && ops[run].kind == ' ' {
				run++
			}
			if run == len(ops) || run-end > 2*ctx {
				end = min(end+ctx, len(ops))
				break
			}
			end = run
		}
		aStart, bStart, aLen, bLen := ops[start].ai, ops[start].bi, 0, 0
		var body strings.Builder
		for _, o := range ops[start:end] {
			switch o.kind {
			case ' ':
				aLen++
				bLen++
				body.WriteString(" " + x[o.ai])
			case '-':
				aLen++
				body.WriteString("-" + x[o.ai])
			case '+':
				bLen++
				body.WriteString("+" + y[o.bi])
			}
		}
		fmt.Fprintf(&out, "@@ -%d,%d +%d,%d @@\n%s", aStart+1, aLen, bStart+1, bLen, body.String())
		i = end
	}
	return out.String()
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	l := strings.SplitAfter(s, "\n")
	if l[len(l)-1] == "" {
		l = l[:len(l)-1]
	}
	if last := l[len(l)-1]; !strings.HasSuffix(last, "\n") {
		l[len(l)-1] = last + "\n\\ No newline at end of file\n"
	}
	return l
}

type op struct {
	kind   byte
	ai, bi int
}

// diffOps is a longest-common-subsequence diff, after trimming the common
// head and tail (files here are small: the agent caps them).
func diffOps(x, y []string) []op {
	var ops []op
	h := 0
	for h < len(x) && h < len(y) && x[h] == y[h] {
		ops = append(ops, op{' ', h, h})
		h++
	}
	t := 0
	for t < len(x)-h && t < len(y)-h && x[len(x)-1-t] == y[len(y)-1-t] {
		t++
	}
	xm, ym := x[h:len(x)-t], y[h:len(y)-t]
	n, m := len(xm), len(ym)
	lcs := make([][]int32, n+1)
	for i := range lcs {
		lcs[i] = make([]int32, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if xm[i] == ym[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	i, j := 0, 0
	for i < n || j < m {
		switch {
		case i < n && j < m && xm[i] == ym[j]:
			ops = append(ops, op{' ', h + i, h + j})
			i++
			j++
		case i < n && (j == m || lcs[i+1][j] >= lcs[i][j+1]):
			ops = append(ops, op{'-', h + i, h + j})
			i++
		default:
			ops = append(ops, op{'+', h + i, h + j})
			j++
		}
	}
	for k := 0; k < t; k++ {
		ops = append(ops, op{' ', len(x) - t + k, len(y) - t + k})
	}
	return ops
}

// ChangedLines counts added and removed lines.
func ChangedLines(a, b []byte) int {
	n := 0
	for _, o := range diffOps(splitLines(string(a)), splitLines(string(b))) {
		if o.kind != ' ' {
			n++
		}
	}
	return n
}
