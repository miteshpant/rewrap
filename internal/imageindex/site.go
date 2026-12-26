package main

import (
	_ "embed"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

//go:embed dashboard.html.tmpl
var dashboardTmpl string

var funcs = template.FuncMap{
	"date":  func(s *Snapshot) string { return s.Date.Format("2006-01-02") },
	"width": func(p float64) string { return fmt.Sprintf("%.1f%%", p) },
	"pulls": func(n int64) string {
		switch {
		case n >= 1_000_000_000:
			return fmt.Sprintf("%.1f billion", float64(n)/1e9)
		case n >= 1_000_000:
			return fmt.Sprintf("%.0f million", float64(n)/1e6)
		case n > 0:
			return fmt.Sprintf("%d", n)
		}
		return ""
	},
}

var dashboard = template.Must(template.New("d").Funcs(funcs).Parse(dashboardTmpl))

type page struct {
	*Snapshot
	Delta   *Delta
	History []HistoryPoint
	Sparks  []spark
	SetRows []setRow
	Hub     bool // images were listed from Docker Hub
}

type setRow struct {
	Title string
	Summary
}

type spark struct{ Name, Color, Points string }

func sparkline(h []HistoryPoint, v func(HistoryPoint) float64) string {
	if len(h) < 2 {
		return ""
	}
	var pts []string
	for i, p := range h {
		pts = append(pts, fmt.Sprintf("%.1f,%.1f", float64(i)*600/float64(len(h)-1), 110-v(p)))
	}
	return strings.Join(pts, " ")
}

// WriteSite writes index.html, latest.json, history.json and badge.json
// (a shields.io endpoint) into dir.
func WriteSite(dir string, s *Snapshot, d *Delta, history []HistoryPoint) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if d == nil {
		d = &Delta{}
	}
	view := *s
	view.Results = append([]Result(nil), s.Results...)
	// Most pulled first; images listed from a file keep the file's order.
	sort.SliceStable(view.Results, func(i, j int) bool { return view.Results[i].Pulls > view.Results[j].Pulls })
	hub := false
	for _, r := range s.Results {
		hub = hub || r.Pulls > 0
	}
	f, err := os.Create(filepath.Join(dir, "index.html"))
	if err != nil {
		return err
	}
	p := page{Snapshot: &view, Delta: d, History: history, Hub: hub}
	for _, set := range []struct{ key, title, color string }{
		{SetLatest, "Latest tags", "var(--accent)"},
		{SetPinned, "Commonly pinned older tags", "var(--warn)"},
	} {
		sum, ok := s.Sets[set.key]
		if !ok {
			continue
		}
		p.SetRows = append(p.SetRows, setRow{set.title, sum})
		key := set.key
		if pts := sparkline(history, func(h HistoryPoint) float64 {
			if key == SetPinned {
				return h.Pinned
			}
			return h.Latest
		}); pts != "" {
			p.Sparks = append(p.Sparks, spark{set.title, set.color, pts})
		}
	}
	if err := dashboard.Execute(f, p); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	color := "red"
	switch p := s.Summary.PercentReady; {
	case p >= 75:
		color = "brightgreen"
	case p >= 50:
		color = "green"
	case p >= 25:
		color = "yellow"
	}
	for name, v := range map[string]any{
		"latest.json":  s,
		"history.json": history,
		"badge.json": map[string]any{"schemaVersion": 1, "label": "post-quantum ready (top images)",
			"message": fmt.Sprintf("%.1f%%", s.Summary.PercentReady), "color": color},
	} {
		if err := writeJSON(filepath.Join(dir, name), v); err != nil {
			return err
		}
	}
	return nil
}
