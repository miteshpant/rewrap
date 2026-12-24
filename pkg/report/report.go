// Package report renders scan results as JSON, HTML, SARIF or CSV.
package report

import (
	_ "embed"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/cbom"
	"github.com/miteshpant/rewrap/pkg/scan"
)

// Write renders r in the named format: json, html, sarif or csv.
func Write(w io.Writer, format string, r *scan.Result) error {
	switch format {
	case "json":
		return JSON(w, r)
	case "html":
		return HTML(w, r)
	case "sarif":
		return SARIF(w, r)
	case "csv":
		return CSV(w, r)
	case "cyclonedx", "cbom":
		return cbom.Write(w, r)
	case "cyclonedx-files":
		return cbom.WriteFiles(w, r)
	case "markdown", "md":
		return Markdown(w, r)
	}
	return fmt.Errorf("report: unknown format %q (json, html, sarif, csv, cyclonedx, cyclonedx-files, markdown)", format)
}

// FormatForPath picks a format from a file extension (default json).
func FormatForPath(p string) string {
	if l := strings.ToLower(p); strings.HasSuffix(l, ".cdx.json") || strings.HasSuffix(l, ".cbom.json") {
		return "cyclonedx"
	}
	switch strings.ToLower(filepath.Ext(p)) {
	case ".html", ".htm":
		return "html"
	case ".sarif":
		return "sarif"
	case ".csv":
		return "csv"
	case ".md", ".markdown":
		return "markdown"
	}
	return "json"
}

// JSON writes the result as indented JSON.
func JSON(w io.Writer, r *scan.Result) error {
	r.NonNil()
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// CSV writes one row per finding.
func CSV(w io.Writer, r *scan.Result) error {
	cw := csv.NewWriter(w)
	cw.Write([]string{"location", "format", "risk", "quantum_vulnerable", "algorithms", "migrate", "advice", "detail"})
	for _, f := range r.Findings {
		cw.Write([]string{csvCell(f.Location), csvCell(f.Format), f.Risk.String(), fmt.Sprint(f.QuantumVulnerable),
			csvCell(algoNames(f.Algorithms)), csvCell(f.Migrate), csvCell(f.Advice), csvCell(f.Detail)})
	}
	cw.Flush()
	return cw.Error()
}

// csvCell keeps a spreadsheet from reading a value as a formula: findings
// can come from uploads anyone with an agent or import token writes.
func csvCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func algoNames(as []algo.Info) string {
	var n []string
	seen := map[string]bool{}
	for _, a := range as {
		if !seen[a.Name] {
			seen[a.Name] = true
			n = append(n, a.Name)
		}
	}
	return strings.Join(n, ", ")
}

// SARIF writes findings with risk above "none" as SARIF 2.1.0, for code
// scanning dashboards (GitHub, GitLab, Azure DevOps).
func SARIF(w io.Writer, r *scan.Result) error {
	type msg struct {
		Text string `json:"text"`
	}
	type rule struct {
		ID               string `json:"id"`
		Name             string `json:"name"`
		ShortDescription msg    `json:"shortDescription"`
		HelpURI          string `json:"helpUri,omitempty"`
	}
	type region struct {
		StartLine int `json:"startLine"`
	}
	type loc struct {
		PhysicalLocation struct {
			ArtifactLocation struct {
				URI       string `json:"uri"`
				URIBaseID string `json:"uriBaseId,omitempty"`
			} `json:"artifactLocation"`
			Region *region `json:"region,omitempty"`
		} `json:"physicalLocation"`
	}
	type result struct {
		RuleID     string            `json:"ruleId"`
		Level      string            `json:"level"`
		Message    msg               `json:"message"`
		Locations  []loc             `json:"locations"`
		Properties map[string]string `json:"properties,omitempty"`
	}
	rules := map[string]rule{}
	results := []result{}
	root := sarifRoot(r.Source)
	for _, f := range r.Findings {
		if f.Risk == algo.RiskNone {
			continue
		}
		id := "rewrap/" + strings.ToLower(strings.NewReplacer(" ", "-", "/", "-", "#", "", ".", "").Replace(f.Format))
		if f.QuantumVulnerable {
			id += "/quantum-vulnerable"
		}
		rules[id] = rule{ID: id, Name: f.Format, ShortDescription: msg{f.Format + " protected by at-risk cryptography"},
			HelpURI: "https://github.com/miteshpant/rewrap#what-rewrap-detects"}
		if r := f.Labels["rule"]; r != "" { // misuse findings carry their own rule
			id = "rewrap/" + r
			title := r
			if len(f.Algorithms) > 0 {
				title = f.Algorithms[0].Name
			}
			rules[id] = rule{ID: id, Name: r, ShortDescription: msg{title}, HelpURI: "https://miteshpant.github.io/rewrap/misuse/#" + r}
		}
		level := "note"
		switch {
		case f.Risk >= algo.RiskHigh:
			level = "error"
		case f.Risk == algo.RiskMedium:
			level = "warning"
		}
		// Code scanning tools expect paths relative to the repository
		// root: the git repository the scan root is in, else the scan
		// root, named in originalUriBaseIds.
		uri := f.Location
		based := false
		if root != "" {
			if abs, err := filepath.Abs(uri); err == nil && !strings.Contains(uri, "://") {
				if rel, err := filepath.Rel(root, abs); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
					uri, based = rel, true
				}
			}
		} else if base := strings.TrimSuffix(r.Source, "/"); base != "" && strings.HasPrefix(uri, base+"/") {
			uri = strings.TrimPrefix(uri, base+"/")
		}
		text := fmt.Sprintf("%s (%s risk) uses %s.", f.Format, f.Risk, algoNames(f.Algorithms))
		if f.Advice != "" {
			text += " " + f.Advice
		}
		// One result per line a finding covers, so each is annotated.
		lines := f.Lines
		if len(lines) == 0 {
			lines = []int{f.Line}
		}
		for _, ln := range lines {
			var l loc
			l.PhysicalLocation.ArtifactLocation.URI = filepath.ToSlash(uri)
			if based {
				l.PhysicalLocation.ArtifactLocation.URIBaseID = "%SRCROOT%"
			}
			if ln > 0 {
				l.PhysicalLocation.Region = &region{StartLine: ln}
			}
			t := text
			if len(lines) > 1 {
				if d := lineDetail(f.Detail, ln); d != "" {
					t = fmt.Sprintf("%s (%s risk): %s.", f.Format, f.Risk, d)
					if f.Advice != "" {
						t += " " + f.Advice
					}
				}
			}
			results = append(results, result{RuleID: id, Level: level, Message: msg{t}, Locations: []loc{l},
				Properties: map[string]string{"migrate": f.Migrate}})
		}
	}
	var ruleList []rule
	for _, ru := range rules {
		ruleList = append(ruleList, ru)
	}
	run := map[string]any{
		"tool":    map[string]any{"driver": map[string]any{"name": "rewrap", "version": r.Version, "informationUri": "https://github.com/miteshpant/rewrap", "rules": ruleList}},
		"results": results,
	}
	if root != "" {
		run["originalUriBaseIds"] = map[string]any{"%SRCROOT%": map[string]string{"uri": (&url.URL{Scheme: "file", Path: filepath.ToSlash(root) + "/"}).String()}}
	}
	doc := map[string]any{
		"version": "2.1.0",
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"runs":    []any{run},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

// sarifRoot is the directory SARIF paths are relative to: the git
// repository a local scan root is in (code scanning matches paths from the
// repository's root), else the scan root itself. It is "" for a location
// that is not a local directory or file (s3://, a network target).
func sarifRoot(source string) string {
	if source == "" || strings.Contains(source, "://") {
		return ""
	}
	abs, err := filepath.Abs(source)
	if err != nil {
		return ""
	}
	st, err := os.Stat(abs)
	if err != nil {
		return ""
	}
	if !st.IsDir() {
		abs = filepath.Dir(abs)
	}
	for d := abs; ; d = filepath.Dir(d) {
		if _, err := os.Stat(filepath.Join(d, ".git")); err == nil {
			return d
		}
		if filepath.Dir(d) == d {
			return abs
		}
	}
}

// lineDetail returns the part of a finding's detail about one line
// ("line 12: ..."), or "".
func lineDetail(detail string, line int) string {
	prefix := fmt.Sprintf("line %d: ", line)
	for _, part := range strings.Split(detail, "; ") {
		if strings.HasPrefix(part, prefix) {
			return part
		}
	}
	return ""
}

//go:embed report.html.tmpl
var htmlTemplate string

var funcs = template.FuncMap{
	"bytes": humanBytes,
	"algos": algoNames,
	"pct": func(n, total int) float64 {
		if total == 0 {
			return 0
		}
		return float64(n) * 100 / float64(total)
	},
	"scoreReason": scan.ScoreReason,
	"scoreClass": func(s int) string {
		switch {
		case s >= 85:
			return "none"
		case s >= 60:
			return "medium"
		case s >= 30:
			return "high"
		}
		return "critical"
	},
	"migrateLabel": func(m string) string {
		switch m {
		case scan.MigrateRewrap:
			return "Rewrap migrate (RWP, no other key needed)"
		case scan.MigrateWithKey:
			return "Decrypt & re-encrypt (needs key)"
		}
		return "Manual (rotate / reissue)"
	},
	"rel": func(source, loc string) string {
		if r := strings.TrimPrefix(loc, strings.TrimSuffix(source, "/")); r != loc && r != "" {
			return strings.TrimLeft(r, "/\\")
		}
		return loc
	},
	"risks": func() []string { return []string{"critical", "high", "medium", "low", "none"} },
}

var tmpl = template.Must(template.New("report").Funcs(funcs).Parse(htmlTemplate))

// HTML writes a self-contained HTML report (no external resources).
func HTML(w io.Writer, r *scan.Result) error { return tmpl.Execute(w, r) }

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// mdCell makes text safe inside a Markdown table cell: pipes are escaped
// and HTML is neutralized (PR comments render HTML).
func mdCell(s string) string {
	return strings.NewReplacer("|", "\\|", "<", "&lt;", ">", "&gt;", "\n", " ", "`", "'").Replace(s)
}

// Markdown writes a compact summary for CI job summaries and PR comments.
// The first line is a marker so bots can find and update their comment.
func Markdown(w io.Writer, r *scan.Result) error {
	var b strings.Builder
	s := r.Summary
	b.WriteString("<!-- rewrap-report -->\n## Rewrap: quantum exposure\n\n")
	switch r.Assessment {
	case scan.AssessmentNone:
		fmt.Fprintf(&b, "**Not assessed:** nothing could be read (%d errors). This is not a clean result.\n\n", s.Errors)
	case scan.AssessmentPartial:
		fmt.Fprintf(&b, "**Exposure score: %d/100 (incomplete evidence: %s)** · %d with cryptography · %d quantum-vulnerable\n\n",
			r.Score, r.Gaps(), s.Findings, s.QuantumVulnerable)
	default:
		fmt.Fprintf(&b, "**Exposure score: %d/100** · %d objects scanned · %d with cryptography · %d quantum-vulnerable\n\n",
			r.Score, s.Objects, s.Findings, s.QuantumVulnerable)
	}
	if r.Assessment != scan.AssessmentNone {
		if why := scan.ScoreReason(s); why != "" {
			b.WriteString(why + "\n\n")
		}
	}
	if s.Findings == 0 {
		b.WriteString("No cryptographic material found.\n")
	} else {
		b.WriteString("| Risk | Count |\n|---|---:|\n")
		for _, k := range []string{"critical", "high", "medium", "low", "none"} {
			if n := s.ByRisk[k]; n > 0 {
				fmt.Fprintf(&b, "| %s | %d |\n", k, n)
			}
		}
		listed := 0
		for _, f := range r.Findings {
			if f.Risk == algo.RiskNone {
				continue
			}
			if listed == 0 {
				b.WriteString("\n### Findings\n\n| Risk | Location | Format | Algorithms | Fix |\n|---|---|---|---|---|\n")
			}
			if listed == 25 {
				fmt.Fprintf(&b, "\n…and more. Download the full report from the workflow run.\n")
				break
			}
			loc := f.Location
			if base := strings.TrimSuffix(r.Source, "/"); base != "" && strings.HasPrefix(loc, base+"/") {
				loc = strings.TrimPrefix(loc, base+"/")
			}
			if f.Line > 0 {
				loc = fmt.Sprintf("%s:%d", loc, f.Line)
			}
			qv := ""
			if f.QuantumVulnerable {
				qv = " (quantum-vulnerable)"
			}
			fmt.Fprintf(&b, "| %s%s | `%s` | %s | %s | %s |\n", f.Risk, qv, mdCell(loc), mdCell(f.Format), mdCell(algoNames(f.Algorithms)), mdCell(f.Advice))
			listed++
		}
	}
	fmt.Fprintf(&b, "\n<sub>Generated by [Rewrap](https://github.com/miteshpant/rewrap) %s. Read-only scan: nothing was decrypted or uploaded.</sub>\n", mdCell(r.Version))
	_, err := io.WriteString(w, b.String())
	return err
}
