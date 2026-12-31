// SPDX-License-Identifier: FSL-1.1-ALv2

package agility

import (
	"encoding/csv"
	"fmt"
	"html/template"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
)

func days(r [2]float64) string {
	if r[0] == r[1] {
		return fmt.Sprintf("%g", r[0])
	}
	return fmt.Sprintf("%g–%g", r[0], r[1])
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// Headline sums the drill up in a few lines.
func (r *Report) Headline() []string {
	if r.Affected == 0 {
		return []string{fmt.Sprintf("Nothing in the %s is affected: agility score 100/100.", plural(r.Scanned, "finding read", "findings read"))}
	}
	named := 0
	for _, s := range r.Systems {
		if s.ID != "" {
			named++
		}
	}
	where := "in " + plural(named, "system", "systems") + extra(r)
	if named == 0 {
		where = "none of them assigned to a system (no application in the planning file claims them, or none was given with --config)"
	}
	score := fmt.Sprintf("Agility score: %d/100 (the share of affected usage, weighted by priority, that could switch within %d days", r.Score, r.WindowDays)
	if r.Unassigned > 0 {
		// TR-5: work nobody owns is not counted as ready.
		score += "; findings no system claims do not count: nobody owns that work yet"
	}
	lines := []string{
		fmt.Sprintf("Affected: %d of %s, %s.", r.Affected, plural(r.Scanned, "finding", "findings"), where),
		score + ").",
	}
	if r.Median > 0 || r.P90 > 0 {
		slowest := fmt.Sprintf("the slowest system takes up to %g days", r.Slowest)
		if r.CriticalSystem == "" {
			slowest = fmt.Sprintf("the slowest work, which no system claims, takes up to %g days", r.Slowest)
		}
		lines = append(lines, fmt.Sprintf("Time to switch: half within %g days, 90%% within %g days; %s.", r.Median, r.P90, slowest))
	}
	if r.Unknown > 0 {
		lines = append(lines, fmt.Sprintf("No estimate: %s (a supplier without a date, or a format nobody has looked at).", plural(r.Unknown, "finding", "findings")))
	}
	return lines
}

func extra(r *Report) string {
	var p []string
	if r.Unassigned > 0 {
		p = append(p, fmt.Sprintf("%d not assigned to a system", r.Unassigned))
	}
	if r.Excepted > 0 {
		p = append(p, fmt.Sprintf("%d under an exception", r.Excepted))
	}
	if r.OutOfScope > 0 {
		p = append(p, fmt.Sprintf("%d more outside the scenario's scope", r.OutOfScope))
	}
	if len(p) == 0 {
		return ""
	}
	return " (" + strings.Join(p, ", ") + ")"
}

func itemName(it Item) string {
	s := it.Path.Describe()
	if it.CA {
		s = "reissue certificate authorities"
	}
	if it.Vendor != "" {
		s += " (" + it.Vendor + ")"
	}
	return s
}

// WriteText writes the drill for a terminal.
func (r *Report) WriteText(w io.Writer) error {
	fmt.Fprintf(w, "Crypto-agility drill: %s\n", r.Scenario.Name)
	fmt.Fprintf(w, "%s\nReplace with: %s\n\n", r.Scenario.Summary, r.Scenario.Replace)
	for _, l := range r.Headline() {
		fmt.Fprintln(w, l)
	}
	if r.Affected == 0 {
		return nil
	}
	if len(r.Critical) > 0 {
		fmt.Fprintf(w, "\nCritical path (%s):\n", r.Systems[0].Name)
		for i, it := range r.Critical {
			fmt.Fprintf(w, "  %d. %s: %s, %s days (%s)\n", i+1, StageNames[it.Stage], itemName(it), days(it.Effort), plural(it.Findings, "finding", "findings"))
		}
	}
	tw := tabwriter.NewWriter(w, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "\nSYSTEM\tOWNER\tFINDINGS\tDAYS\tDEADLINE\t")
	for _, s := range r.Systems {
		d := days(s.End)
		if s.Unknown {
			d += " + unknown"
		}
		dl := s.Deadline
		if dl == "" {
			dl = s.TargetDate
		}
		if s.Late {
			dl += " (late)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\t\n", s.Name, orDefault(s.Owner, "-"), s.Findings, d, orDefault(dl, "-"))
	}
	tw.Flush()
	tw = tabwriter.NewWriter(w, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "\nWORK\tSYSTEM\tSTAGE\tFINDINGS\tDAYS\tWHY\t")
	for _, it := range r.Items {
		d := days(it.End)
		if it.Unknown {
			d = "unknown"
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%s\t%s\t\n", itemName(it), it.SystemName, it.Stage, it.Findings, d, it.Why)
	}
	tw.Flush()
	fmt.Fprintln(w, "\nHow to read it:")
	for _, n := range r.Notes {
		fmt.Fprintf(w, "  - %s\n", n)
	}
	return nil
}

// WriteCSV writes one row per work item, for a spreadsheet or a tracker.
func (r *Report) WriteCSV(w io.Writer) error {
	cw := csv.NewWriter(w)
	cw.Write([]string{"system", "system_name", "owner", "path", "ca", "stage", "findings", "excepted", "weight",
		"effort_days_min", "effort_days_max", "end_days_min", "end_days_max", "unknown", "deadline", "vendor", "algorithms", "formats", "examples", "why"})
	f := func(x float64) string { return strconv.FormatFloat(x, 'f', -1, 64) }
	for _, it := range r.Items {
		cw.Write([]string{csvCell(it.System), csvCell(it.SystemName), csvCell(it.Owner), csvCell(string(it.Path)), strconv.FormatBool(it.CA), strconv.Itoa(it.Stage),
			strconv.Itoa(it.Findings), strconv.Itoa(it.Excepted), f(it.Weight), f(it.Effort[0]), f(it.Effort[1]), f(it.End[0]), f(it.End[1]),
			strconv.FormatBool(it.Unknown), csvCell(it.Deadline), csvCell(it.Vendor), csvCell(strings.Join(it.Algorithms, "; ")), csvCell(strings.Join(it.Formats, "; ")),
			csvCell(strings.Join(it.Examples, "; ")), csvCell(it.Why)})
	}
	cw.Flush()
	return cw.Error()
}

// csvCell keeps a spreadsheet from reading a value as a formula: examples
// and names come from scan uploads.
func csvCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

var htmlPage = template.Must(template.New("drill").Funcs(template.FuncMap{
	"days": days, "item": itemName, "stage": func(n int) string { return StageNames[n] }, "plural": plural,
	"pct": func(n, total int) int {
		if total == 0 {
			return 0
		}
		return n * 100 / total
	},
}).Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Crypto-agility drill: {{.Scenario.Name}}</title>
<style>
:root{--ink:#1b1f3b;--muted:#5d6280;--line:#e3e5ee;--bad:#b42318;--warn:#b54708;--good:#067647;--accent:#3538cd}
*{box-sizing:border-box}body{font:15px/1.5 -apple-system,system-ui,"Segoe UI",sans-serif;color:var(--ink);margin:0;background:#f7f7fa}
main{max-width:1040px;margin:0 auto;padding:32px 28px 48px}
h1{font-size:1.55rem;margin:.2rem 0}h2{font-size:1.1rem;margin:2rem 0 .6rem}
.muted{color:var(--muted)}.kicker{text-transform:uppercase;letter-spacing:.06em;font-size:.75rem;color:var(--muted)}
.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-top:1.2rem}
.card{background:#fff;border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.big{font-size:2rem;font-weight:700;line-height:1.1}.bad{color:var(--bad)}.warn{color:var(--warn)}.good{color:var(--good)}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top;font-size:.9rem}
th{background:#f2f3f8;font-size:.75rem;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
ol.path{background:#fff;border:1px solid var(--line);border-radius:10px;padding:12px 16px 12px 36px;margin:0}
ol.path li{margin:.3rem 0}.tag{display:inline-block;padding:0 7px;border-radius:9px;font-size:.75rem;font-weight:600;background:#eef0ff;color:var(--accent)}
.late{background:#fee4e2;color:var(--bad)}.unk{background:#fef0c7;color:var(--warn)}
ul.notes{color:var(--muted);font-size:.85rem}
@media print{body{background:#fff}main{padding:0}.card,table,ol.path{break-inside:avoid}}
</style></head><body><main>
<div class="kicker">Crypto-agility drill{{if .Organization}} · {{.Organization}}{{end}} · {{.Generated.Format "2 January 2006"}}</div>
<h1>{{.Scenario.Name}}</h1>
<p class="muted">{{.Scenario.Summary}} <b>Replace with:</b> {{.Scenario.Replace}}</p>
<div class="cards">
 <div class="card"><div class="big {{if ge .Score 70}}good{{else if ge .Score 40}}warn{{else}}bad{{end}}">{{.Score}}<span class="muted" style="font-size:1rem">/100</span></div><div class="muted">agility score: affected usage that could switch within {{.WindowDays}} days</div></div>
 <div class="card"><div class="big">{{.Affected}}</div><div class="muted">affected findings of {{.Scanned}}</div></div>
 <div class="card"><div class="big">{{.Median}}<span class="muted" style="font-size:1rem"> / {{.P90}} d</span></div><div class="muted">days until half / 90% could switch</div></div>
 <div class="card"><div class="big {{if gt .Unknown 0}}warn{{end}}">{{.Unknown}}</div><div class="muted">findings with no estimate</div></div>
</div>
{{if .Critical}}<h2>Critical path{{with index .Systems 0}}: {{.Name}}, up to {{index .End 1}} days{{end}}</h2>
<ol class="path">{{range .Critical}}<li><b>{{stage .Stage}}</b>: {{item .}}, {{days .Effort}} days ({{plural .Findings "finding" "findings"}}) <span class="muted">— {{.Why}}</span></li>{{end}}</ol>{{end}}
<h2>Systems</h2>
<table><tr><th>System</th><th>Owner</th><th>Findings</th><th>Days</th><th>Deadline</th></tr>
{{range .Systems}}<tr><td>{{.Name}}</td><td>{{.Owner}}</td><td>{{.Findings}}</td><td>{{days .End}}{{if .Unknown}} <span class="tag unk">+ unknown</span>{{end}}</td>
<td>{{if .Deadline}}{{.Deadline}}{{else}}{{.TargetDate}}{{end}}{{if .Late}} <span class="tag late">late</span>{{end}}</td></tr>{{end}}</table>
<h2>Work, by owner</h2>
<table><tr><th>Work</th><th>System</th><th>Stage</th><th>Findings</th><th>Done by day</th><th>Why</th></tr>
{{range .Items}}<tr><td>{{item .}}{{if .Excepted}} <span class="tag">{{.Excepted}} excepted</span>{{end}}</td><td>{{.SystemName}}<div class="muted">{{.Owner}}</div></td><td>{{.Stage}}</td><td>{{.Findings}}</td>
<td>{{if .Unknown}}<span class="tag unk">unknown</span>{{else}}{{days .End}}{{end}}</td><td class="muted">{{.Why}}{{if .Examples}}<div>e.g. {{index .Examples 0}}</div>{{end}}</td></tr>{{end}}</table>
<h2>How to read it</h2><ul class="notes">{{range .Notes}}<li>{{.}}</li>{{end}}</ul>
<p class="muted" style="font-size:.8rem">Made by Rewrap from the latest scans and the planning file. A tabletop drill: nothing was changed.</p>
</main></body></html>`))

// WriteHTML writes the drill as a page to share or print (board report).
func (r *Report) WriteHTML(w io.Writer) error { return htmlPage.Execute(w, r) }
