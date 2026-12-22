// SPDX-License-Identifier: FSL-1.1-ALv2

package tickets

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/miteshpant/rewrap/pkg/agility"
	"github.com/miteshpant/rewrap/pkg/plan"
)

// DrillKeyPrefix starts the key of every crypto-agility drill ticket:
// rewrap-drill:<scenario>:<system>. These tickets are separate from the
// migration plan's (rewrap:<system>), so a drill never changes them.
const DrillKeyPrefix = "rewrap-drill:"

// DrillWanted turns a drill into one ticket per system that has work: what
// would have to change if the scenario happened, in order, with the
// estimate and deadline. Work outside every system is left out (it has no
// owner to send it to). systems supplies teams for routing.
func DrillWanted(rep *agility.Report, systems []plan.System, reportURL string) []Wanted {
	team := map[string]plan.System{}
	for _, s := range systems {
		team[s.ID] = s
	}
	bySys := map[string][]agility.Item{}
	for _, it := range rep.Items {
		if it.System != "" {
			bySys[it.System] = append(bySys[it.System], it)
		}
	}
	var out []Wanted
	for _, sr := range rep.Systems {
		if sr.ID == "" {
			continue
		}
		items := bySys[sr.ID]
		sys := team[sr.ID]
		var b strings.Builder
		fmt.Fprintf(&b, "Crypto-agility drill: %s.\n%s\n\n", rep.Scenario.Name, rep.Scenario.Summary)
		fmt.Fprintf(&b, "If this happened, %s would need %d change(s) covering %d finding(s), done by day %s at the latest", sr.Name, len(items), sr.Findings, dayText(sr.End))
		if sr.Unknown {
			b.WriteString(", plus work nobody can estimate yet")
		}
		b.WriteString(".\n")
		if d := orStr(sr.Deadline, sr.TargetDate); d != "" {
			fmt.Fprintf(&b, "Deadline: %s", d)
			if sr.Late {
				b.WriteString(" (the slowest estimate ends after it)")
			}
			b.WriteString("\n")
		}
		fmt.Fprintf(&b, "Replace with: %s\n\nWork, in order:\n", rep.Scenario.Replace)
		h := sha256.New()
		fmt.Fprintf(h, "%s|%v|", rep.Scenario.ID, rep.Params)
		for i, it := range items {
			name := it.Path.Describe()
			if it.CA {
				name = "reissue certificate authorities"
			}
			when := "no estimate: " + it.Why
			if !it.Unknown {
				when = fmt.Sprintf("days %s to %s", dayText(it.Start), dayText(it.End))
			}
			fmt.Fprintf(&b, "%d. %s (%s): %d finding(s); %s\n", i+1, name, agility.StageNames[it.Stage], it.Findings, when)
			for _, e := range it.Examples {
				fmt.Fprintf(&b, "   - %s\n", e)
			}
			fmt.Fprintf(h, "%s|%v|%d|%v|%v|%t;", it.Path, it.CA, it.Findings, it.Effort, it.End, it.Unknown)
		}
		b.WriteString("\nThis is a drill: nothing is broken today. The ticket shows how ready the system is, and updates when the drill is run again.")
		if reportURL != "" {
			fmt.Fprintf(&b, "\nDrill report: %s", reportURL)
		}
		prio := 3
		switch {
		case sr.Late:
			prio = 2
		case sr.Unknown:
			prio = 3
		default:
			prio = 4
		}
		out = append(out, Wanted{
			Name: sr.Name,
			Work: len(items),
			What: "change(s)",
			Content: Content{
				Key:      DrillKeyPrefix + rep.Scenario.ID + ":" + sr.ID,
				Summary:  fmt.Sprintf("Crypto-agility drill (%s): %s needs %d change(s), up to %s days", rep.Scenario.ID, sr.Name, len(items), dayText([2]float64{sr.End[1], sr.End[1]})),
				Body:     b.String(),
				Owner:    sys.Owner,
				Team:     sys.Team,
				Priority: prio,
				Digest:   "v2-" + hex.EncodeToString(h.Sum(nil))[:16],
			},
		})
	}
	return out
}

func dayText(r [2]float64) string {
	if r[0] == r[1] {
		return fmt.Sprintf("%g", r[0])
	}
	return fmt.Sprintf("%g–%g", r[0], r[1])
}

func orStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
