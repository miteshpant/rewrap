package agility

import (
	"encoding/csv"
	"strings"
	"testing"
)

// Review SRV-6: work item text comes from scan uploads; a spreadsheet
// opening the drill's CSV must not run it as a formula.
func TestDrillCSVGuardsFormulas(t *testing.T) {
	r := &Report{Items: []Item{{System: "=cmd|' /C calc'!A0", SystemName: "+1", Owner: "@SUM(1)", Vendor: "-2",
		Examples: []string{`=HYPERLINK("http://attacker.example/","x")`}, Why: "\t=1", Deadline: "2030-01-01"}}}
	var b strings.Builder
	if err := r.WriteCSV(&b); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(strings.NewReader(b.String())).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	for _, cell := range rows[1] {
		if cell != "" && strings.ContainsRune("=+-@\t\r", rune(cell[0])) {
			t.Errorf("cell %q starts a formula", cell)
		}
	}
	if rows[1][14] != "2030-01-01" {
		t.Errorf("plain cell changed: %q", rows[1][14])
	}
}
