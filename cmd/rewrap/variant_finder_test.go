//go:build rewrap_finder && !rewrap_scanner && !rewrap_remediator && !rewrap_agentwatch

package main

import (
	"slices"
	"strings"
	"testing"
)

func TestFinderCommands(t *testing.T) {
	want := sorted(everyCommand, finderCommands)
	if got := commandNames(); !slices.Equal(got, want) {
		t.Fatalf("rewrap-finder commands\n got %v\nwant %v", got, want)
	}
	for _, c := range sorted(sharedCommands, scannerCommands, remediatorCommands, allOnlyCommands) {
		if code, out := runCLI(c); code != exitUsage || !strings.Contains(out, "unknown command") {
			t.Errorf("%s: exit %d, want unknown command\n%s", c, code, out)
		}
	}
}
