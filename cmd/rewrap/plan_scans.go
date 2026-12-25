//go:build !rewrap_finder && !rewrap_agentwatch

package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/miteshpant/rewrap/pkg/plan"
	"github.com/miteshpant/rewrap/pkg/scan"
)

// readPlanScans reads saved scans for planning (board, owners check,
// tickets sync). A file must be a Rewrap scan, not any JSON: one with
// neither a source nor findings ({} or a planning file given by mistake)
// is refused, so it cannot pass a coverage gate as "nothing at risk".
// Then only what the scans say now is kept (plan.LatestScans): the newest
// scan of each place, each finding once. What was left out is said on
// standard error.
func readPlanScans(e *env, paths []string) ([]*scan.Result, error) {
	var results []*scan.Result
	for _, path := range paths {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var res scan.Result
		if err := json.Unmarshal(b, &res); err != nil {
			return nil, fmt.Errorf("%s is not a rewrap JSON scan: %w", path, err)
		}
		if res.Source == "" && len(res.Findings) == 0 {
			return nil, fmt.Errorf("%s is not a rewrap JSON scan: it names no source and lists no findings (save one with rewrap scan <location> -o scan.json)", path)
		}
		results = append(results, &res)
	}
	kept, notes := plan.LatestScans(results)
	for _, n := range notes {
		fmt.Fprintf(e.stderr, "note: %s\n", n)
	}
	return kept, nil
}
