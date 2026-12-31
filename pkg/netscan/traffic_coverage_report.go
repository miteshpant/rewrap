// SPDX-License-Identifier: FSL-1.1-ALv2

package netscan

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/miteshpant/rewrap/pkg/scan"
)

// CoverageReport is what `rewrap traffic --coverage` writes: the coverage,
// and, when a previous report is given, the change in post-quantum share.
type CoverageReport struct {
	*scan.TrafficCoverage
	// Previous is the share in the earlier report, in percent; Change the
	// difference in points. Both are absent without an earlier report or
	// when either share is unknown.
	Previous *float64 `json:"previous_share,omitempty"`
	Change   *float64 `json:"change_points,omitempty"`
	Share    *float64 `json:"share"`
}

// NewCoverageReport builds the report; prev may be nil.
func NewCoverageReport(c, prev *scan.TrafficCoverage) CoverageReport {
	r := CoverageReport{TrafficCoverage: c}
	if s, ok := c.Total.Share(); ok {
		s = round1(s)
		r.Share = &s
		if prev != nil {
			if p, ok := prev.Total.Share(); ok {
				p = round1(p)
				d := round1(s - p)
				r.Previous, r.Change = &p, &d
			}
		}
	}
	return r
}

func round1(f float64) float64 { return math.Round(f*10) / 10 }

// ReadCoverage reads the coverage from a JSON report written by
// `rewrap traffic --format json` or `rewrap traffic --coverage --format json`.
func ReadCoverage(r io.Reader) (*scan.TrafficCoverage, error) {
	var v struct {
		TrafficCoverage *scan.TrafficCoverage `json:"traffic_coverage"`
		Total           *scan.CoverageCounts  `json:"total"`
	}
	b, err := io.ReadAll(io.LimitReader(r, 256<<20))
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, fmt.Errorf("not a JSON traffic report: %v", err)
	}
	if v.TrafficCoverage != nil {
		return v.TrafficCoverage, nil
	}
	if v.Total != nil {
		var c scan.TrafficCoverage
		if err := json.Unmarshal(b, &c); err != nil {
			return nil, err
		}
		return &c, nil
	}
	return nil, fmt.Errorf("no traffic coverage in this report (write it with rewrap traffic --format json)")
}

func pct(c scan.CoverageCounts) string {
	s, ok := c.Share()
	if !ok {
		return "n/a"
	}
	return strconv.FormatFloat(round1(s), 'f', -1, 64) + "%"
}

// WriteCoverage writes the report as text, json or csv. top limits the
// services and client networks listed in text (0: all).
func WriteCoverage(w io.Writer, r CoverageReport, format string, top int) error {
	switch format {
	case "json":
		e := json.NewEncoder(w)
		e.SetIndent("", "  ")
		return e.Encode(r)
	case "csv":
		return writeCoverageCSV(w, r)
	case "", "text":
		return writeCoverageText(w, r, top)
	}
	return fmt.Errorf("unknown coverage format %q: use text, json or csv", format)
}

func writeCoverageText(w io.Writer, r CoverageReport, top int) error {
	t := r.Total
	if r.Share == nil {
		fmt.Fprintf(w, "Post-quantum key exchange: not known. None of the %d connections says which key exchange it used", t.Connections)
		if t.Failed > 0 {
			fmt.Fprintf(w, " (%d failed handshakes)", t.Failed)
		}
		fmt.Fprintln(w, ". This is not a clean result.")
		return nil
	}
	fmt.Fprintf(w, "Post-quantum key exchange: %s of connections (%d of %d with a known key exchange)\n", pct(t), t.PQ, t.PQ+t.Classical)
	if r.Change != nil {
		sign := ""
		if *r.Change > 0 {
			sign = "+"
		}
		fmt.Fprintf(w, "Change since the previous report: %s%s points (%s%% then)\n", sign, strconv.FormatFloat(*r.Change, 'f', -1, 64), strconv.FormatFloat(*r.Previous, 'f', -1, 64))
	}
	period := ""
	if !r.From.IsZero() {
		period = r.From.Format("2006-01-02") + " to " + r.To.Format("2006-01-02") + " · "
	}
	fmt.Fprintf(w, "%s%d connections · %d resumed · %d with an unknown key exchange · %d failed handshakes\n", period, t.Connections, t.Resumed, t.Unknown, t.Failed)
	for _, what := range []struct {
		name string
		has  bool
	}{{"services", hasOther(r.Services, func(s scan.ServiceCoverage) string { return s.Location })}, {"client networks", hasOther(r.Clients, func(c scan.ClientCoverage) string { return c.Group })}} {
		if what.has {
			fmt.Fprintf(w, "More than 5,000 %s: the rest are counted together as %q.\n", what.name, OtherGroup)
		}
	}
	if r.PerRequest > 0 {
		fmt.Fprintf(w, "%d of them are requests from access logs without a connection number, so each keep-alive request counted as a handshake: log nginx's $connection and $connection_requests (or your proxy's connection ID) to count connections.\n", r.PerRequest)
	}

	list := func(title string, n int) int {
		fmt.Fprintf(w, "\n%s\n", title)
		if top > 0 && n > top {
			return top
		}
		return n
	}
	n := list("Services, lowest post-quantum share first:", len(r.Services))
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SHARE\tPOST-QUANTUM\tCLASSICAL\tUNKNOWN\tFAILED\tSERVICE")
	for _, s := range r.Services[:n] {
		fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%d\t%s\n", pct(s.CoverageCounts), s.PQ, s.Classical, s.Unknown, s.Failed, printable(s.Location, 200))
	}
	tw.Flush()
	if n < len(r.Services) {
		fmt.Fprintf(w, "… and %d more (--top 0 lists all)\n", len(r.Services)-n)
	}

	var never []scan.ClientCoverage
	for _, c := range r.Clients {
		if c.NeverPQ {
			never = append(never, c)
		}
	}
	if len(never) > 0 {
		n = list("Client networks that never used a post-quantum key exchange (clients to update):", len(never))
		tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "NETWORK\tCLASSICAL\tFAILED")
		for _, c := range never[:n] {
			fmt.Fprintf(tw, "%s\t%d\t%d\n", printable(c.Group, 100), c.Classical, c.Failed)
		}
		tw.Flush()
		if n < len(never) {
			fmt.Fprintf(w, "… and %d more\n", len(never)-n)
		}
	} else {
		fmt.Fprintln(w, "\nEvery client network used a post-quantum key exchange at least once.")
	}

	if len(r.SuspectPaths) > 0 {
		n = list("Paths that may drop the post-quantum handshake (other networks get through; confirm from a machine in that network):", len(r.SuspectPaths))
		tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "CONFIDENCE\tNETWORK\tFAILED\tCLASSICAL\tSERVICE\tCHECK")
		for _, p := range r.SuspectPaths[:n] {
			check := printable(p.Check, 200)
			if check == "" {
				check = "(test by hand)"
			}
			fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%s\t%s\n", p.Confidence, printable(p.Client, 100), p.Failed, p.Classical, printable(p.Service, 200), check)
		}
		tw.Flush()
		if n < len(r.SuspectPaths) {
			fmt.Fprintf(w, "… and %d more\n", len(r.SuspectPaths)-n)
		}
		fmt.Fprintln(w, "High: classical handshakes from that network succeed, only some fail. Medium: every handshake from it fails.")
	}

	if len(r.Days) > 1 {
		fmt.Fprintln(w, "\nBy day:")
		tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "DAY\tSHARE\tCONNECTIONS\tFAILED")
		for _, d := range r.Days {
			fmt.Fprintf(tw, "%s\t%s\t%d\t%d\n", d.Date, pct(d.CoverageCounts), d.Connections, d.Failed)
		}
		tw.Flush()
	}
	return nil
}

// csvSafe keeps a cell from running as a spreadsheet formula.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func writeCoverageCSV(w io.Writer, r CoverageReport) error {
	cw := csv.NewWriter(w)
	cw.Write([]string{"kind", "name", "share_percent", "connections", "post_quantum", "classical", "unknown", "resumed", "failed_handshakes", "never_post_quantum"})
	row := func(kind, name string, c scan.CoverageCounts, never string) {
		share := ""
		if s, ok := c.Share(); ok {
			share = strconv.FormatFloat(round1(s), 'f', -1, 64)
		}
		cw.Write([]string{kind, csvSafe(name), share, strconv.Itoa(c.Connections), strconv.Itoa(c.PQ), strconv.Itoa(c.Classical),
			strconv.Itoa(c.Unknown), strconv.Itoa(c.Resumed), strconv.Itoa(c.Failed), never})
	}
	row("total", "all", r.Total, "")
	for _, s := range r.Services {
		row("service", s.Location, s.CoverageCounts, "")
	}
	for _, c := range r.Clients {
		row("client_network", c.Group, c.CoverageCounts, strconv.FormatBool(c.NeverPQ))
	}
	for _, d := range r.Days {
		row("day", d.Date, d.CoverageCounts, "")
	}
	for _, p := range r.SuspectPaths {
		row("suspect_path", p.Client+" -> "+p.Service+" ("+p.Confidence+")", p.CoverageCounts, "")
	}
	cw.Flush()
	return cw.Error()
}

// hasOther reports whether a list has the row that counts the rest.
func hasOther[T any](rows []T, name func(T) string) bool {
	for _, r := range rows {
		if name(r) == OtherGroup {
			return true
		}
	}
	return false
}
