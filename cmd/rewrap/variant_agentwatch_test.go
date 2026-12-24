//go:build rewrap_agentwatch && !rewrap_scanner && !rewrap_remediator && !rewrap_finder

package main

import (
	"slices"
	"strings"
	"testing"
)

func TestAgentwatchCommands(t *testing.T) {
	want := sorted(everyCommand, agentwatchCommands)
	if got := commandNames(); !slices.Equal(got, want) {
		t.Fatalf("rewrap-agentwatch commands\n got %v\nwant %v", got, want)
	}
	for _, c := range sorted(sharedCommands, finderCommands, scannerCommands, remediatorCommands, allOnlyCommands) {
		if code, out := runCLI(c); code != exitUsage || !strings.Contains(out, "unknown command") {
			t.Errorf("%s: exit %d, want unknown command\n%s", c, code, out)
		}
	}
}
