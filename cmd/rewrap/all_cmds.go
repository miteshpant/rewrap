//go:build !rewrap_scanner && !rewrap_remediator && !rewrap_finder

package main

// Commands only the all-in-one rewrap has: planning, demo data and the
// readiness index.

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/miteshpant/rewrap"

	"github.com/miteshpant/rewrap/pkg/demo"
	"github.com/miteshpant/rewrap/pkg/plan"
	"github.com/miteshpant/rewrap/pkg/readiness"
	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/pkg/store"
)

func init() {
	register("board", cmdBoard)
	register("demo", cmdDemo)
	register("index", cmdIndex)
}

func cmdBoard(e *env, args []string) error {
	fs := newFlags(e, "board")
	cfgPath := fs.String("config", "", "planning file: systems, owners, target dates and exceptions (JSON)")
	format := fs.String("format", "", "html, json, csv, or federal (the OMB M-23-02 inventory of quantum-vulnerable cryptography, CSV) (default: from -o extension, else html)")
	out := fs.String("o", "", "output file (default stdout)")
	org := fs.String("org", "", "organization name shown in the report")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return exitError{exitUsage, "board needs one or more saved scans (rewrap scan <location> --format json -o scan.json)"}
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
	p := plan.Build(results, cfg.Systems, cfg.Exceptions, time.Now(), cfg.Vendors...)
	p.Organization = cfg.Organization
	if *org != "" {
		p.Organization = *org
	}
	f := *format
	if f == "" {
		switch strings.ToLower(filepath.Ext(*out)) {
		case ".json":
			f = "json"
		case ".csv":
			f = "csv"
		default:
			f = "html"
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
	case "html":
		err = plan.Board(w, p, plan.BoardOptions{})
	case "csv":
		err = plan.CSV(w, p)
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		err = enc.Encode(p)
	case "federal":
		// The OMB M-23-02 / M-26-15 inventory of quantum-vulnerable
		// cryptography, as CSV; what is missing goes to standard error.
		rows, sum := plan.FederalInventory(results, cfg.Systems, cfg.Exceptions, cfg.Vendors)
		if err = plan.WriteFederalCSV(w, rows); err == nil {
			fmt.Fprint(e.stderr, sum.String())
		}
		return err
	case "federal-plan":
		// The OMB M-26-15 migration plan: one row per system with fix or
		// replace, deadlines, the target date's phase and TLS 1.3.
		rows, sum := plan.FederalMigrationPlan(results, cfg.Systems, cfg.Vendors, time.Now())
		if err = plan.WriteMigrationCSV(w, rows); err == nil {
			fmt.Fprint(e.stderr, sum.String())
		}
		return err
	default:
		return exitError{exitUsage, "unknown format " + f + " (html, json, csv, federal or federal-plan)"}
	}
	if err == nil && *out != "" {
		fmt.Fprintf(e.stderr, "%d at risk, %d ready, %d accepted, %d overdue systems → %s\n",
			p.Totals.AtRisk, p.Totals.Ready, p.Totals.Excepted, p.Totals.Overdue, *out)
	}
	return err
}

func cmdDemo(e *env, args []string) error {
	fs := newFlags(e, "demo")
	upload := fs.String("upload", "", "also upload the demo data to this S3 location (creates the bucket)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	dir := "rewrap-demo"
	if len(pos) > 0 {
		dir = pos[0]
	}
	l, err := demo.Generate(dir)
	if err != nil {
		return err
	}
	if *upload != "" {
		if err := uploadDemo(e, l, *upload); err != nil {
			return err
		}
		l.Data = *upload
	}
	fmt.Fprintf(e.stdout, `Created %d demo files in %s

Try:
  rewrap scan %s                                   # what is at risk?
  rewrap scan %s -o report.html                    # shareable report
  rewrap plan %s --keyring %s --pgp-key %s
  rewrap migrate %s --keyring %s --pgp-key %s --yes
  rewrap scan %s                                   # score after the upgrade
`, len(l.Files), l.Data, l.Data, l.Data, l.Data, l.Keyring, l.PGPKey, l.Data, l.Keyring, l.PGPKey, l.Data)
	return nil
}

func uploadDemo(e *env, l *demo.Layout, location string) error {
	dst, err := store.OpenS3(e.ctx, location)
	if err != nil {
		return err
	}
	if err := dst.CreateBucket(e.ctx); err != nil && !strings.Contains(err.Error(), "BucketAlready") {
		return fmt.Errorf("create bucket: %w", err)
	}
	for _, rel := range l.Files {
		f, err := os.Open(filepath.Join(l.Data, filepath.FromSlash(rel)))
		if err != nil {
			return err
		}
		st, _ := f.Stat()
		err = dst.Put(e.ctx, rel, f, st.Size())
		f.Close()
		if err != nil {
			return fmt.Errorf("upload %s: %w", rel, err)
		}
	}
	fmt.Fprintf(e.stdout, "Uploaded %d demo files to %s\n", len(l.Files), location)
	return nil
}

func cmdIndex(e *env, args []string) error {
	fs := newFlags(e, "index")
	var lists multiFlag
	fs.Var(&lists, "list", "site list: lines of domain, rank,domain or domain,category (repeatable; append :category to set a default)")
	optout := fs.String("optout", "", "file of domains to exclude")
	out := fs.String("out", "", "output directory for the dashboard and data")
	previous := fs.String("previous", "", "previous latest.json, to report changes")
	history := fs.String("history", "", "history.json to extend")
	workers := fs.Int("workers", 16, "concurrent probes")
	timeout := fs.Duration("timeout", 8*time.Second, "per-connection timeout")
	maxSites := fs.Int("max", 0, "probe at most this many sites (0 = all)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if len(lists) == 0 || *out == "" {
		return exitError{exitUsage, "index needs --list and --out"}
	}
	var targets []readiness.Target
	seen := map[string]bool{}
	for _, l := range lists {
		path, cat := l, "top"
		if i := strings.LastIndex(l, ":"); i > 0 && !strings.Contains(l[i:], string(filepath.Separator)) {
			path, cat = l[:i], l[i+1:]
		}
		ts, err := readiness.LoadTargets(path, cat)
		if err != nil {
			return err
		}
		for _, t := range ts {
			if !seen[t.Domain] {
				seen[t.Domain] = true
				targets = append(targets, t)
			}
		}
	}
	if *optout != "" {
		b, err := os.ReadFile(*optout)
		if err != nil {
			return err
		}
		var domains []string
		for _, l := range strings.Split(string(b), "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
				domains = append(domains, l)
			}
		}
		targets = readiness.ApplyOptOut(targets, domains)
	}
	if *maxSites > 0 && len(targets) > *maxSites {
		targets = targets[:*maxSites]
	}
	fmt.Fprintf(e.stderr, "Probing %d sites...\n", len(targets))
	snap := readiness.Run(e.ctx, targets, readiness.Options{Workers: *workers, Timeout: *timeout})
	snap.Tool = "rewrap " + rewrap.Version
	var prev *readiness.Snapshot
	if *previous != "" {
		p, err := readiness.Load(*previous)
		if err != nil {
			return err
		}
		prev = p
	}
	var hist []readiness.HistoryPoint
	if *history != "" {
		h, err := readiness.LoadHistory(*history)
		if err != nil {
			return err
		}
		hist = h
	}
	hist = readiness.AppendHistory(hist, snap)
	delta := readiness.Compare(prev, snap)
	if err := readiness.WriteSite(*out, snap, delta, hist); err != nil {
		return err
	}
	s := snap.Summary
	fmt.Fprintf(e.stdout, "%d of %d reachable sites (%.1f%%) negotiate post-quantum key exchange; %d unreachable; %d accept TLS 1.0/1.1. Dashboard: %s\n",
		s.PostQuantum, s.Reachable, s.PercentPQ, s.Scanned-s.Reachable, s.LegacyTLS, filepath.Join(*out, "index.html"))
	return nil
}
