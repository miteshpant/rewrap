package main

import (
	"bytes"
	"sort"
	"strings"
	"testing"
)

// The commands each binary must have (docs/binaries.md). rewrap has them
// all; rewrap-finder, rewrap-scanner and rewrap-remediator have exactly
// their own lists.
var (
	everyCommand       = []string{"version"}
	sharedCommands     = []string{"inspect", "pqcheck", "policies", "verify"} // scanner and remediator
	finderCommands     = []string{"assign", "discover", "reconcile"}
	scannerCommands    = []string{"aws", "azure", "drill", "gcp", "import-cbom", "k8s", "libs", "mcp", "misuse", "report", "scan", "traffic", "windows"}
	remediatorCommands = []string{"age", "cert", "cms", "decrypt", "demo", "encrypt", "fix", "keygen", "keys", "migrate", "pgp", "plan", "rehearsal", "remediate", "sign"}
	allOnlyCommands    = []string{"board", "index", "owners", "tickets", "up"}
	agentwatchCommands = []string{"agents", "enforce"} // also in rewrap
)

func commandNames() []string {
	var got []string
	for c := range commands {
		got = append(got, c)
	}
	sort.Strings(got)
	return got
}

func sorted(lists ...[]string) []string {
	var out []string
	for _, l := range lists {
		out = append(out, l...)
	}
	sort.Strings(out)
	return out
}

func runCLI(args ...string) (int, string) {
	var out, errOut bytes.Buffer
	code := run(args, strings.NewReader(""), &out, &errOut)
	return code, out.String() + errOut.String()
}

// Every binary prints its own name in its help, and says so when a command
// belongs to another binary.
func TestVariantHelp(t *testing.T) {
	code, out := runCLI("--help")
	if code != exitOK || !strings.HasPrefix(out, "Usage: "+progName+" ") {
		t.Fatalf("help: exit %d\n%s", code, out)
	}
	for _, c := range commandNames() {
		if !strings.Contains(out, c) {
			t.Errorf("help does not mention %q", c)
		}
	}
}
