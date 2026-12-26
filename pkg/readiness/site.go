package readiness

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

//go:embed dashboard.html.tmpl
var dashboardTmpl string

var categoryNames = map[string]string{
	"top": "Top sites", "bank": "Banks", "government": "Government", "health": "Healthcare",
	"security": "Security vendors", "cloud": "Cloud and SaaS", "retail": "Retail", "media": "News and media",
	"telecom": "Communications", "energy": "Energy", "federal": "U.S. federal government (.gov)",
}

func categoryName(c string) string {
	if n, ok := categoryNames[c]; ok {
		return n
	}
	if c == "" {
		return "Other"
	}
	return strings.ToUpper(c[:1]) + c[1:]
}

type categoryRow struct {
	Key, Name string
	CategorySummary
}

type page struct {
	*Snapshot
	Delta      *Delta
	History    []HistoryPoint
	Categories []categoryRow
	Trends     []trendLine
	TopGroups  []groupRow
}

type groupRow struct {
	Name  string
	Count int
}

// trendLine is one line of the trend chart.
type trendLine struct{ Name, Color, Points string }

var trendColors = []string{"var(--accent)", "var(--no)", "var(--yes)", "var(--warn)"}

// trends returns one line per category, for the largest categories (by
// reachable sites) with at least two dated points, so each line compares
// like with like when sites are added to the index. With no such category
// it falls back to the overall percentage.
func trends(h []HistoryPoint, s *Snapshot) []trendLine {
	type cat struct {
		key string
		n   int
	}
	var cats []cat
	for k, c := range s.Summary.Categories {
		cats = append(cats, cat{k, c.Reachable})
	}
	sort.Slice(cats, func(i, j int) bool {
		if cats[i].n != cats[j].n {
			return cats[i].n > cats[j].n
		}
		return cats[i].key < cats[j].key
	})
	var out []trendLine
	for _, c := range cats {
		if len(out) == len(trendColors) {
			break
		}
		var pts []string
		for i, p := range h {
			if v, ok := p.Categories[c.key]; ok && len(h) > 1 {
				pts = append(pts, fmt.Sprintf("%.1f,%.1f", float64(i)*600/float64(len(h)-1), 110-v))
			}
		}
		if len(pts) >= 2 {
			out = append(out, trendLine{categoryName(c.key), trendColors[len(out)], strings.Join(pts, " ")})
		}
	}
	if len(out) == 0 {
		if pts := sparkline(h); pts != "" {
			out = append(out, trendLine{"All sites", trendColors[0], pts})
		}
	}
	return out
}

// sparkline returns SVG polyline points for the history (600x120 box).
func sparkline(h []HistoryPoint) string {
	if len(h) < 2 {
		return ""
	}
	var pts []string
	for i, p := range h {
		x := float64(i) * 600 / float64(len(h)-1)
		y := 110 - p.PercentPQ
		pts = append(pts, fmt.Sprintf("%.1f,%.1f", x, y))
	}
	return strings.Join(pts, " ")
}

var funcs = template.FuncMap{
	"category": categoryName,
	"date":     func(s *Snapshot) string { return s.Date.Format("2006-01-02") },
	"signed": func(f float64) string {
		if f > 0 {
			return fmt.Sprintf("+%.1f", f)
		}
		return fmt.Sprintf("%.1f", f)
	},
	"width": func(p float64) string { return fmt.Sprintf("%.1f%%", p) },
	"sub":   func(a, b int) int { return a - b },
}

var dashboard = template.Must(template.New("d").Funcs(funcs).Parse(dashboardTmpl))

// WriteSite writes the dashboard and its data into dir: index.html,
// latest.json, history.json and badge.json (a shields.io endpoint).
func WriteSite(dir string, s *Snapshot, d *Delta, history []HistoryPoint) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if d == nil {
		d = &Delta{}
	}
	results := append([]Result(nil), s.Results...)
	sort.SliceStable(results, func(i, j int) bool {
		a, b := results[i], results[j]
		if a.Reachable != b.Reachable {
			return a.Reachable
		}
		if (a.Rank == 0) != (b.Rank == 0) {
			return a.Rank != 0
		}
		if a.Rank != b.Rank {
			return a.Rank < b.Rank
		}
		return a.Domain < b.Domain
	})
	view := *s
	view.Results = results
	p := page{Snapshot: &view, Delta: d, History: history, Trends: trends(history, s)}
	for k, c := range s.Summary.Categories {
		p.Categories = append(p.Categories, categoryRow{k, categoryName(k), c})
	}
	sort.Slice(p.Categories, func(i, j int) bool { return p.Categories[i].PercentPQ > p.Categories[j].PercentPQ })
	for g, n := range s.Summary.Groups {
		p.TopGroups = append(p.TopGroups, groupRow{g, n})
	}
	sort.Slice(p.TopGroups, func(i, j int) bool { return p.TopGroups[i].Count > p.TopGroups[j].Count })

	f, err := os.Create(filepath.Join(dir, "index.html"))
	if err != nil {
		return err
	}
	if err := dashboard.Execute(f, p); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	color := "red"
	switch {
	case s.Summary.PercentPQ >= 75:
		color = "brightgreen"
	case s.Summary.PercentPQ >= 50:
		color = "green"
	case s.Summary.PercentPQ >= 25:
		color = "yellow"
	}
	files := map[string]any{
		"latest.json":  s,
		"history.json": history,
		"badge.json": map[string]any{"schemaVersion": 1, "label": "post-quantum TLS (top sites)",
			"message": fmt.Sprintf("%.1f%%", s.Summary.PercentPQ), "color": color},
	}
	for name, v := range files {
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, name), append(b, '\n'), 0o644); err != nil {
			return err
		}
	}
	return nil
}
