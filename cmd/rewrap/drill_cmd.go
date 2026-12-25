//go:build !rewrap_remediator && !rewrap_finder && !rewrap_agentwatch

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
)

func init() { register("drill", cmdDrill) }

func cmdDrill(e *env, args []string) error {
	fs := newFlags(e, "drill")
	d := addDrillFlags(fs)
	format := fs.String("format", "", "text, json, csv, html, or cyclonedx (a CBOM of the affected findings, each with its switch path) (default: from -o extension, else text)")
	out := fs.String("o", "", "output file (default stdout)")
	list := fs.Bool("list", false, "list the built-in scenarios and exit")
	withFix := fs.Bool("with-fix", false, "estimate configuration and library work that rewrap fix rules cover as review, merge and deployment only")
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
	in, err := d.load(pos)
	if err != nil {
		return err
	}
	sc := in.scenario
	f := *format
	rep, err := agility.Run(slices.Values(in.results), in.cfg, sc, agility.Options{Params: in.params, Settings: in.settings, Now: time.Now(), Annotate: f == "cyclonedx", WithFix: *withFix})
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
		systems := "systems"
		if len(rep.Systems) == 1 {
			systems = "system"
		}
		fmt.Fprintf(e.stderr, "%s: agility score %d/100, %d affected findings in %d %s → %s\n",
			sc.ID, rep.Score, rep.Affected, len(rep.Systems), systems, *out)
	}
	if *minScore >= 0 && rep.Score < *minScore {
		return exitError{exitGate, fmt.Sprintf("agility score %d is below --min-score %d", rep.Score, *minScore)}
	}
	return nil
}
