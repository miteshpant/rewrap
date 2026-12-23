//go:build rewrap_remediator && !rewrap_scanner && !rewrap_finder && !rewrap_agentwatch

package main

import (
	"slices"
	"strings"
	"testing"
)

func TestRemediatorCommands(t *testing.T) {
	want := sorted(everyCommand, sharedCommands, remediatorCommands)
	if got := commandNames(); !slices.Equal(got, want) {
		t.Fatalf("rewrap-remediator commands\n got %v\nwant %v", got, want)
	}
	for _, c := range sorted(finderCommands, scannerCommands, allOnlyCommands) {
		if code, out := runCLI(c); code != exitUsage || !strings.Contains(out, "unknown command") {
			t.Errorf("%s: exit %d, want unknown command\n%s", c, code, out)
		}
	}
}
