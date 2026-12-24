//go:build !rewrap_scanner && !rewrap_remediator && !rewrap_finder && !rewrap_agentwatch

// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/plan"
)

// cmdOwners imports owners from a CMDB or spreadsheet export into a planning
// file, and checks how many findings have an owner.
func cmdOwners(e *env, args []string) error {
	if len(args) == 0 {
		return exitError{exitUsage, "usage: rewrap owners import <file> --plan plan.json | rewrap owners check --plan plan.json <scan.json>..."}
	}
	switch args[0] {
	case "import":
		return ownersImport(e, args[1:])
	case "check":
		return ownersCheck(e, args[1:])
	}
	return exitError{exitUsage, fmt.Sprintf("owners: unknown subcommand %q (import or check)", args[0])}
}

func ownersImport(e *env, args []string) error {
	fs := newFlags(e, "owners import")
	planPath := fs.String("plan", "plan.json", "planning file to create or update")
	source := fs.String("source", "", "name for this import; importing the same source again replaces it (default: the file name)")
	app := fs.String("app", "", "column with the application name (default: found by name)")
	owner := fs.String("owner", "", "column with the owner")
	team := fs.String("team", "", "column with the support group")
	assets := fs.String("assets", "", "comma-separated columns with hosts, IPs, buckets or paths")
	dry := fs.Bool("dry-run", false, "show what would change without writing the planning file")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return exitError{exitUsage, "owners import needs one file: a CSV or a ServiceNow JSON export"}
	}
	b, err := os.ReadFile(pos[0])
	if err != nil {
		return err
	}
	src := *source
	if src == "" {
		src = filepath.Base(pos[0])
	}
	o := plan.ImportOptions{AppColumn: *app, OwnerColumn: *owner, TeamColumn: *team, Source: "import: " + src}
	if *assets != "" {
		o.AssetColumns = strings.Split(*assets, ",")
	}
	im, err := plan.Import(b, o)
	if err != nil {
		return err
	}
	cfg := &plan.Config{}
	if pb, err := os.ReadFile(*planPath); err == nil {
		if cfg, err = plan.ParseConfig(pb); err != nil {
			return fmt.Errorf("%s: %w", *planPath, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	merged, mr := plan.MergeReport(cfg, im.Systems, o.Source)
	added, updated, removed := mr.Added, mr.Updated, mr.Removed
	if err := merged.Validate(); err != nil {
		return err
	}
	cols := []string{}
	for _, k := range []string{"app", "owner", "team", "assets", "classification", "exposure", "status"} {
		if v := im.Columns[k]; v != "" {
			cols = append(cols, fmt.Sprintf("%s=%q", k, v))
		}
	}
	fmt.Fprintf(e.stdout, "Read %d rows (%d retired or decommissioned left out, %d without an application or asset skipped): %d applications, %d assets.\nColumns: %s\n",
		im.Rows, im.Retired, im.Skipped, len(im.Systems), im.Assets, strings.Join(cols, ", "))
	for _, w := range append(im.Warnings, mr.Warnings...) {
		fmt.Fprintf(e.stdout, "  warning: %s\n", w)
	}
	verb := "Updated"
	if *dry {
		verb = "Would update"
	}
	fmt.Fprintf(e.stdout, "%s %s: %d added, %d updated, %d removed (gone from this source).\n", verb, *planPath, added, updated, removed)
	if *dry {
		return nil
	}
	out, _ := json.MarshalIndent(merged, "", "  ")
	if err := os.WriteFile(*planPath, append(out, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Check coverage: rewrap owners check --plan %s <scan.json>...\n", *planPath)
	return nil
}

func ownersCheck(e *env, args []string) error {
	fs := newFlags(e, "owners check")
	planPath := fs.String("plan", "plan.json", "planning file")
	min := fs.Int("min-coverage", 0, "exit with code 3 if fewer than this percent of at-risk findings have an owner (for CI)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return exitError{exitUsage, "owners check needs one or more saved scans (rewrap scan <location> --host $(hostname) -o scan.json)"}
	}
	pb, err := os.ReadFile(*planPath)
	if err != nil {
		return err
	}
	cfg, err := loadPlanFile(e, *planPath, pb)
	if err != nil {
		return err
	}
	results, err := readPlanScans(e, pos)
	if err != nil {
		return err
	}
	p := plan.Build(results, cfg.Systems, cfg.Exceptions, time.Now(), cfg.Vendors...)
	t := p.Totals
	if t.AtRisk == 0 {
		fmt.Fprintln(e.stdout, "No findings at risk: nothing needs an owner.")
		return nil
	}
	fmt.Fprintf(e.stdout, "%d%% of findings at risk have an owner (%d of %d).\n", t.OwnerCoverage, t.Owned, t.AtRisk)
	if inSys := t.AtRisk - t.Unassigned - t.Owned; inSys > 0 {
		fmt.Fprintf(e.stdout, "%d are in an application with no owner set.\n", inSys)
	}
	if len(p.Unowned) > 0 {
		fmt.Fprintln(e.stdout, "\nNo application claims these (add them to the CMDB, or a pattern to the planning file):")
		for _, g := range p.Unowned {
			fmt.Fprintf(e.stdout, "  %-40s %4d  e.g. %s\n", g.Where, g.Findings, g.Example)
		}
	}
	if *min > 0 && t.OwnerCoverage < *min {
		return exitError{exitGate, fmt.Sprintf("owner coverage %d%% is below %d%%", t.OwnerCoverage, *min)}
	}
	return nil
}

// loadPlanFile reads an existing planning file for a command that only
// reads it: patterns this version refuses are left out with a warning
// (plan.LoadConfig), so a file that worked before still works.
func loadPlanFile(e *env, name string, b []byte) (*plan.Config, error) {
	cfg, warn, err := plan.LoadConfig(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	for _, w := range warn {
		fmt.Fprintf(e.stderr, "warning: %s: %s\n", name, w)
	}
	return cfg, nil
}
