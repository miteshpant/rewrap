//go:build !rewrap_remediator && !rewrap_finder

package main

// The crypto-agility drill: in rewrap and rewrap-scanner. It reads saved
// scans and the planning file and changes nothing.

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/miteshpant/rewrap/pkg/agility"
	"github.com/miteshpant/rewrap/pkg/cbom"
	"github.com/miteshpant/rewrap/pkg/plan"
	"github.com/miteshpant/rewrap/pkg/scan"
)

func init() { register("drill", cmdDrill) }

func cmdDrill(e *env, args []string) error {
	fs := newFlags(e, "drill")
	scenario := fs.String("scenario", "quantum", "built-in scenario ID (see --list) or a scenario file (JSON)")
	var params multiFlag
	fs.Var(&params, "param", "scenario parameter as name=value (repeatable), e.g. --param issuer=\"Example CA\"")
	cfgPath := fs.String("config", "", "planning file: systems, owners, target dates, exceptions and vendors (JSON)")
	settingsPath := fs.String("settings", "", "drill settings: effort per path, overrides, score window (JSON)")
	format := fs.String("format", "", "text, json, csv, html, or cyclonedx (a CBOM of the affected findings, each with its switch path) (default: from -o extension, else text)")
	out := fs.String("o", "", "output file (default stdout)")
	list := fs.Bool("list", false, "list the built-in scenarios and exit")
	minScore := fs.Int("min-score", -1, "exit with code 3 if the agility score is below this (for CI)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if *list {
		tw := tabwriter.NewWriter(e.stdout, 2, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tSCENARIO\tPARAMETERS\t")
		for _, s := range agility.Builtins() {
			var ps []string
			for _, p := range s.Params {
				n := p.Name
				if !p.Required {
					n += " (optional)"
				}
				ps = append(ps, n)
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t\n", s.ID, s.Name, strings.Join(ps, ", "))
		}
		return tw.Flush()
	}
	if len(pos) == 0 {
		return exitError{exitUsage, "drill needs one or more saved scans (rewrap scan <location> --format json -o scan.json)"}
	}
	sc, ok := agility.Builtin(*scenario)
	if !ok {
		b, err := os.ReadFile(*scenario)
		if err != nil {
			return exitError{exitUsage, fmt.Sprintf("%q is neither a built-in scenario (see --list) nor a readable file", *scenario)}
		}
		if sc, err = agility.ParseScenario(b); err != nil {
			return fmt.Errorf("%s: %w", *scenario, err)
		}
	}
	pm := map[string]string{}
	for _, p := range params {
		k, v, ok := strings.Cut(p, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return exitError{exitUsage, fmt.Sprintf("--param %q: use name=value", p)}
		}
		pm[strings.TrimSpace(k)] = v
	}
	cfg := &plan.Config{}
	if *cfgPath != "" {
		b, err := os.ReadFile(*cfgPath)
		if err != nil {
			return err
		}
		if cfg, err = plan.ParseConfig(b); err != nil {
			return fmt.Errorf("%s: %w", *cfgPath, err)
		}
	}
	var settings agility.Settings
	if *settingsPath != "" {
		b, err := os.ReadFile(*settingsPath)
		if err != nil {
			return err
		}
		if settings, err = agility.ParseSettings(b); err != nil {
			return fmt.Errorf("%s: %w", *settingsPath, err)
		}
	}
	var results []*scan.Result
	for _, path := range pos {
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var res scan.Result
		if err := json.Unmarshal(b, &res); err != nil {
			return fmt.Errorf("%s is not a rewrap JSON scan: %w", path, err)
		}
		results = append(results, &res)
	}
	if len(pm) == 0 {
		pm = nil
	}
	f := *format
	rep, err := agility.Run(slices.Values(results), cfg, sc, agility.Options{Params: pm, Settings: settings, Now: time.Now(), Annotate: f == "cyclonedx"})
	if err != nil {
		return exitError{exitUsage, err.Error()}
	}
	if f == "" {
		switch strings.ToLower(filepath.Ext(*out)) {
		case ".json":
			f = "json"
		case ".csv":
			f = "csv"
		case ".html", ".htm":
			f = "html"
		default:
			f = "text"
		}
	}
	var w io.Writer = e.stdout
	if *out != "" {
		file, err := os.Create(*out)
		if err != nil {
			return err
		}
		defer file.Close()
		w = file
	}
	switch f {
	case "text":
		err = rep.WriteText(w)
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		err = enc.Encode(rep)
	case "csv":
		err = rep.WriteCSV(w)
	case "html":
		err = rep.WriteHTML(w)
	case "cyclonedx":
		err = cbom.Write(w, rep.Annotated...)
	default:
		return exitError{exitUsage, "unknown format " + f + " (text, json, csv, html or cyclonedx)"}
	}
	if err != nil {
		return err
	}
	if *out != "" {
		fmt.Fprintf(e.stderr, "%s: agility score %d/100, %d affected findings in %d systems → %s\n",
			sc.ID, rep.Score, rep.Affected, len(rep.Systems), *out)
	}
	if *minScore >= 0 && rep.Score < *minScore {
		return exitError{exitGate, fmt.Sprintf("agility score %d is below --min-score %d", rep.Score, *minScore)}
	}
	return nil
}
