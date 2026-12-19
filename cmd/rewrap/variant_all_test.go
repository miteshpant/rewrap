//go:build !rewrap_scanner && !rewrap_remediator

package main

import (
	"slices"
	"testing"
)

func TestAllInOneHasEveryCommand(t *testing.T) {
	want := sorted(sharedCommands, scannerCommands, remediatorCommands, allOnlyCommands)
	if got := commandNames(); !slices.Equal(got, want) {
		t.Fatalf("rewrap commands\n got %v\nwant %v", got, want)
	}
}
