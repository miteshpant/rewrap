//go:build !rewrap_scanner && !rewrap_remediator && !rewrap_finder

package main

import (
	"slices"
	"testing"
)

func TestAllInOneHasEveryCommand(t *testing.T) {
	want := sorted(everyCommand, sharedCommands, finderCommands, scannerCommands, remediatorCommands, allOnlyCommands)
	if got := commandNames(); !slices.Equal(got, want) {
		t.Fatalf("rewrap commands\n got %v\nwant %v", got, want)
	}
}
