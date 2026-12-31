package plan

import (
	"encoding/csv"
	"fmt"
	"html/template"
	"io"
	"math"
	"strconv"
	"strings"
)

// BoardOptions tune the board report.
type BoardOptions struct {
	Organization string
}

var boardTmpl = template.Must(template.New("board").Funcs(template.FuncMap{
	"sparkline": sparkline,
	"date":      func(s string) string { return orDefault(s, "not set") },
	"pct":       func(f *float64) string { return strconv.FormatFloat(math.Round(*f*10)/10, 'f', -1, 64) + "%" },
	"add":       func(a, b int) int { return a + b },
}).Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Post-quantum migration: {{.Org}}</title>
<style>
body{font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;color:#1b1f24;max-width:960px;margin:2rem auto;padding:0 1rem}
h1{font-size:1.6rem;margin:0}h2{font-size:1.15rem;margin:2rem 0 .5rem;border-bottom:1px solid #d0d7de;padding-bottom:.25rem}
.sub{color:#57606a}.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:.75rem;margin:1.25rem 0}
.tile{border:1px solid #d0d7de;border-radius:8px;padding:.75rem}.tile b{display:block;font-size:1.6rem}
table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;padding:.4rem .5rem;border-bottom:1px solid #eaeef2;vertical-align:top}
th{background:#f6f8fa}.bar{display:inline-block;vertical-align:middle;margin-right:.5rem;background:#eaeef2;border-radius:4px;height:8px;width:100px}.nw{white-space:nowrap}.bar i{display:block;height:8px;border-radius:4px;background:#1a7f37}
.overdue{color:#cf222e;font-weight:600}.mono{font-family:ui-monospace,monospace;font-size:13px;word-break:break-all}.why{color:#57606a;font-size:13px}
@media print{body{margin:0}}
</style></head><body>
<h1>Post-quantum migration status</h1>
<div class="sub">{{.Org}} · generated {{.P.Generated.Format "2006-01-02"}}</div>

<div class="tiles">
<div class="tile"><b>{{.P.Totals.Progress}}%</b>ready</div>
<div class="tile"><b>{{.P.Totals.AtRisk}}</b>at risk</div>
<div class="tile"><b>{{.P.Totals.Overdue}}</b>systems overdue</div>
<div class="tile"><b>{{.P.Totals.Excepted}}</b>accepted risks</div>
<div class="tile"><b>{{.P.Totals.Unassigned}}</b>at risk without an owner</div>
{{if .P.Vendors}}<div class="tile"><b>{{.P.Totals.VendorsWithoutPlan}}</b>vendors without a plan</div>{{end}}
</div>
{{with .P.Trend}}<h2>Trend: quantum-vulnerable findings</h2><p>{{sparkline .}}</p>{{end}}

<h2>Systems</h2>
<table><tr><th>System</th><th>Owner</th><th>Target</th><th>Progress</th><th>At risk</th><th>Status</th></tr>
{{range .P.Systems}}<tr><td>{{.System.Name}}</td><td>{{.System.Owner}}</td><td class="nw">{{date .System.TargetDate}}</td>
<td class="nw"><div class="bar"><i style="width:{{.Progress}}%"></i></div>{{.Progress}}%</td><td>{{.AtRisk}}</td>
<td>{{if .NoEvidence}}<span class="overdue">no evidence</span>{{else if .Overdue}}<span class="overdue">overdue</span>{{else if and (eq .AtRisk 0) .UnscannedCount}}<span class="overdue">not every place rescanned</span>{{else if and (eq .AtRisk 0) (eq .Excepted 0)}}done{{else if eq .AtRisk 0}}accepted risks only{{else}}on track{{end}}</td></tr>
{{else}}<tr><td colspan="6">No systems defined yet. Group findings into systems with owners and target dates.</td></tr>{{end}}
</table>

{{with .P.Traffic}}<h2>Real traffic</h2>
<p>{{if .Share}}<b>{{pct .Share}}</b> of connections seen in traffic logs used a post-quantum key exchange ({{.PQ}} of {{add .PQ .Classical}} with a known key exchange){{else}}Traffic logs do not say which key exchange connections used{{end}}{{if .Failed}}; {{.Failed}} handshakes failed{{end}}.{{if .SuspectPaths}} <span class="overdue">{{.SuspectPaths}} network path(s) may drop the larger post-quantum handshake</span>: test each with <span class="mono">rewrap pqcheck</span> from that network before switching more traffic over.{{end}}</p>
{{if .BelowTarget}}<p><span class="overdue">{{.BelowTarget}} application(s) below their post-quantum target.</span></p>{{end}}
{{if .Applications}}<table><tr><th>Application</th><th>Owner</th><th>Post-quantum share</th><th>Target</th><th>Connections</th><th>Paths to check</th></tr>
{{range .Applications}}<tr><td>{{.Name}}</td><td>{{.Owner}}</td><td>{{if .Share}}{{pct .Share}}{{else}}not known{{end}}</td><td>{{if .Target}}{{if .BelowTarget}}<span class="overdue">below {{pct .Target}}</span>{{else}}{{pct .Target}} met{{end}}{{end}}</td><td>{{.Connections}}</td><td>{{if .SuspectPaths}}<span class="overdue">{{.SuspectPaths}}</span>{{end}}</td></tr>{{end}}
</table>{{end}}{{end}}
<h2>Top risks</h2>
<table><tr><th>Score</th><th>Location</th><th>System</th><th>Why</th></tr>
{{range .P.TopRisks}}<tr><td>{{.Priority.Score}}</td><td class="mono">{{.Finding.Location}}</td><td>{{or .System "unassigned"}}</td>
<td class="why">{{range $i, $f := .Priority.Factors}}{{if $i}}; {{end}}{{$f.Why}} (+{{$f.Points}}){{end}}</td></tr>
{{else}}<tr><td colspan="4">Nothing at risk.</td></tr>{{end}}
</table>

{{with .P.Vendors}}<h2>Vendor dependencies</h2>
<table><tr><th>Vendor</th><th>Post-quantum status</th><th>At risk</th><th>Committed date</th><th>Evidence</th><th>Notes</th></tr>
{{range .}}<tr><td>{{.Vendor.Name}}</td><td>{{if .NoPlan}}<span class="overdue">no plan</span>{{else}}{{.Vendor.Status}}{{end}}</td><td>{{.AtRisk}}</td>
<td class="nw">{{date .Vendor.DueDate}}</td><td class="why">{{.Vendor.Evidence}}</td>
<td class="why">{{if .Mismatch}}<span class="overdue">claims deployed, but findings are quantum-vulnerable</span>; {{end}}{{if .Overdue}}<span class="overdue">overdue</span>; {{end}}{{if .Stale}}not reviewed in the last year{{end}}</td></tr>{{end}}
</table>{{end}}

{{if or .P.Exceptions .P.ExpiredExceptions}}<h2>Accepted risks</h2>
<table><tr><th>ID</th><th>Scope</th><th>Reason</th><th>Approver</th><th>Expires</th></tr>
{{range .P.Exceptions}}<tr><td class="nw">{{.ID}}</td><td class="mono">{{.Pattern}}</td><td>{{.Reason}}</td><td>{{.Approver}}</td><td class="nw">{{.Expires}}</td></tr>{{end}}
{{range .P.ExpiredExceptions}}<tr><td class="nw">{{.ID}}</td><td class="mono">{{.Pattern}}</td><td>{{.Reason}}</td><td>{{.Approver}}</td><td class="overdue">expired {{.Expires}}</td></tr>{{end}}
</table>{{end}}

<h2>How priorities are scored</h2>
<p class="why">Each item scores 0–100: how long the data must stay secret (up to 35), exposure (internet or third parties 20, backups 15, internal 10),
cryptographic risk (up to 30) and effort (RWP upgrades with Rewrap's own keys 15, re-encryption with another tool's key 8, manual changes 3, so quick wins come first).
Accepted risks are excluded until their expiry date.</p>
</body></html>
`))

// sparkline renders the trend as an inline SVG.
func sparkline(points []TrendPoint) template.HTML {
	if len(points) == 0 {
		return ""
	}
	const w, h = 600.0, 80.0
	top := 1
	for _, p := range points {
		top = max(top, p.AtRisk)
	}
	var b strings.Builder
	fmt.Fprintf(&b, `<svg role="img" aria-label="quantum-vulnerable findings over time" width="100%%" viewBox="0 0 %.0f %.0f">`, w, h+24)
	fmt.Fprintf(&b, `<line x1="5" x2="%.0f" y1="%.0f" y2="%.0f" stroke="#d0d7de"/>`, w-5, h+5, h+5)
	pos := func(i int, n int) (float64, float64) {
		x := 0.0
		if len(points) > 1 {
			x = float64(i) * (w - 20) / float64(len(points)-1)
		}
		return x + 10, h - float64(n)*h/float64(top) + 5
	}
	b.WriteString(`<polyline fill="none" stroke="#cf222e" stroke-width="2.5" points="`)
	for i, p := range points {
		x, y := pos(i, p.AtRisk)
		fmt.Fprintf(&b, "%.1f,%.1f ", x, y)
	}
	b.WriteString(`"/>`)
	for i, p := range points {
		x, y := pos(i, p.AtRisk)
		fmt.Fprintf(&b, `<circle cx="%.1f" cy="%.1f" r="4" fill="#cf222e"><title>%s: %d</title></circle>`, x, y, template.HTMLEscapeString(p.Date), p.AtRisk)
	}
	first, last := points[0], points[len(points)-1]
	if len(points) == 1 {
		fmt.Fprintf(&b, `<text x="10" y="%.0f" font-size="9">%s: %d</text></svg>`, h+22, template.HTMLEscapeString(first.Date), first.AtRisk)
		return template.HTML(b.String())
	}
	fmt.Fprintf(&b, `<text x="10" y="%.0f" font-size="9">%s: %d</text><text x="%.0f" y="%.0f" font-size="9" text-anchor="end">%s: %d</text></svg>`,
		h+22, template.HTMLEscapeString(first.Date), first.AtRisk, w-10, h+22, template.HTMLEscapeString(last.Date), last.AtRisk)
	return template.HTML(b.String())
}

// Board writes a self-contained one-page HTML report for leadership.
func Board(w io.Writer, p *Plan, o BoardOptions) error {
	org := orDefault(o.Organization, orDefault(p.Organization, "Your organization"))
	return boardTmpl.Execute(w, struct {
		Org string
		P   *Plan
	}{org, p})
}

// CSV writes every item, highest priority first, for import into ticketing
// tools or spreadsheets.
func CSV(w io.Writer, p *Plan) error {
	cw := csv.NewWriter(w)
	cw.Write([]string{"score", "location", "format", "risk", "quantum_vulnerable", "system", "owner", "vendor", "migrate", "exception", "why", "advice"})
	for _, it := range p.Items {
		var why []string
		for _, f := range it.Priority.Factors {
			why = append(why, fmt.Sprintf("%s (+%d)", f.Why, f.Points))
		}
		cw.Write(safeRow([]string{strconv.Itoa(it.Priority.Score), it.Finding.Location, it.Finding.Format, it.Finding.Risk.String(),
			strconv.FormatBool(it.Finding.QuantumVulnerable), it.System, it.Owner, it.Vendor, it.Finding.Migrate, it.Exception,
			strings.Join(why, "; "), it.Finding.Advice}))
	}
	cw.Flush()
	return cw.Error()
}

// safeRow neutralizes formula injection in every cell of a row: ids,
// vendors, exceptions and formats come from planning files and scans as
// much as locations do.
func safeRow(row []string) []string {
	for i := range row {
		row[i] = csvSafe(row[i])
	}
	return row
}

// csvSafe neutralizes spreadsheet formula injection.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}
