//go:build !rewrap_scanner && !rewrap_finder && !rewrap_agentwatch

package main

// The live crypto-agility drill: in rewrap and rewrap-remediator, because
// rehearsing stored data runs the real migration (on copies). It never
// changes what is in use.

import (
	"bytes"
	"context"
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
	"github.com/miteshpant/rewrap/pkg/migrate"
	"github.com/miteshpant/rewrap/pkg/rehearsal"
)

func init() { register("rehearsal", cmdRehearsal) }

func cmdRehearsal(e *env, args []string) error {
	fs := newFlags(e, "rehearsal")
	d := addDrillFlags(fs)
	var staging multiFlag
	fs.Var(&staging, "staging", "staging places to exercise, as in the planning file: a folder prefix, a glob, host:NAME or bucket:NAME (repeatable, required)")
	format := fs.String("format", "text", "text or json")
	out := fs.String("o", "", "output file (default stdout)")
	// What the migration needs, passed to it unchanged.
	keyringPath := fs.String("keyring", "", "keyring file, for RWP files (as in migrate)")
	policy := fs.String("policy", "", "target policy for stored data (as in migrate; default: the default policy)")
	var pgpKeys, ageIDs, cmsKeys, pgpRecipients, ageRecipients, cmsRecipients multiFlag
	fs.Var(&pgpKeys, "pgp-key", "OpenPGP private key file (repeatable, as in migrate)")
	fs.Var(&pgpRecipients, "pgp-recipient", "post-quantum OpenPGP public key (repeatable, as in migrate)")
	fs.Var(&ageIDs, "age-identity", "age identity file (repeatable, as in migrate)")
	fs.Var(&ageRecipients, "age-recipient", "post-quantum age recipient (repeatable, as in migrate)")
	fs.Var(&cmsKeys, "cms-key", "PEM private key file (repeatable, as in migrate)")
	fs.Var(&cmsRecipients, "cms-recipient", "ML-KEM public key or certificate (repeatable, as in migrate)")
	zipPass := fs.String("zip-password-file", "", "the archives' current password (as in migrate)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return exitError{exitUsage, "rehearsal needs one or more saved scans (rewrap scan <location> --format json -o scan.json) and --staging"}
	}
	if err := rehearsal.ValidateStaging(staging); err != nil {
		return exitError{exitUsage, err.Error()}
	}
	// Scans record absolute paths: a relative staging folder is resolved
	// against the current folder, keeping a trailing slash.
	for i, p := range staging {
		if strings.Contains(p, "://") || strings.HasPrefix(p, "host:") || strings.HasPrefix(p, "bucket:") || filepath.IsAbs(p) {
			continue
		}
		if abs, err := filepath.Abs(p); err == nil {
			if strings.HasSuffix(p, "/") || strings.HasSuffix(p, string(filepath.Separator)) {
				abs += string(filepath.Separator)
			}
			staging[i] = abs
		}
	}
	in, err := d.load(pos)
	if err != nil {
		return err
	}
	rep, err := agility.Run(slices.Values(in.results), in.cfg, in.scenario, agility.Options{Params: in.params, Settings: in.settings, Now: time.Now(), Annotate: true})
	if err != nil {
		return exitError{exitUsage, err.Error()}
	}

	// Stored data is rehearsed only when keys were given: the migration
	// cannot decrypt without them.
	var migrateArgs []string
	add := func(flag string, vals ...string) {
		for _, v := range vals {
			if v != "" {
				migrateArgs = append(migrateArgs, "--"+flag, v)
			}
		}
	}
	add("keyring", *keyringPath)
	add("policy", *policy)
	add("pgp-key", pgpKeys...)
	add("pgp-recipient", pgpRecipients...)
	add("age-identity", ageIDs...)
	add("age-recipient", ageRecipients...)
	add("cms-key", cmsKeys...)
	add("cms-recipient", cmsRecipients...)
	add("zip-password-file", *zipPass)
	var mig rehearsal.Migrator
	hasKeys := *keyringPath != "" || len(pgpKeys)+len(ageIDs)+len(cmsKeys) > 0 || *zipPass != ""
	if hasKeys {
		mig = func(ctx context.Context, dir string) (*migrate.Report, error) {
			var stdout, stderr bytes.Buffer
			me := &env{stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr, ctx: ctx}
			err := migrateCmd(me, "migrate", append([]string{dir, "--yes", "--json"}, migrateArgs...), false)
			var mr migrate.Report
			if jerr := json.Unmarshal(stdout.Bytes(), &mr); jerr != nil {
				if err == nil {
					err = fmt.Errorf("reading the migration report: %w", jerr)
				}
				return nil, fmt.Errorf("%w %s", err, strings.TrimSpace(stderr.String()))
			}
			return &mr, nil
		}
	}
	ctx := e.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	r, err := rehearsal.Run(ctx, rep, rehearsal.Options{Staging: staging, Migrate: mig})
	if err != nil {
		return exitError{exitUsage, err.Error()}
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
	switch *format {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	case "text":
		writeRehearsal(w, rep, r)
		return nil
	}
	return exitError{exitUsage, "unknown format " + *format + " (text or json)"}
}

func writeRehearsal(w io.Writer, rep *agility.Report, r *rehearsal.Report) {
	fmt.Fprintf(w, "Crypto-agility rehearsal: %s\n", rep.Scenario.Name)
	fmt.Fprintf(w, "Staging: %s. Nothing in use was changed.\n\n", strings.Join(r.Staging, ", "))
	tried := r.Counts[rehearsal.Pass] + r.Counts[rehearsal.Break] + r.Counts[rehearsal.Unreachable]
	// Every affected finding is in one count, so they add up (TR-7).
	skipped := ""
	if n := r.Counts[rehearsal.Skipped]; n > 0 {
		skipped = fmt.Sprintf("; %d skipped (tried, but not applicable: see below)", n)
	}
	fmt.Fprintf(w, "Rehearsed: %d of %d affected findings: %d passed, %d broke, %d unreachable%s.\n", tried, len(r.Results),
		r.Counts[rehearsal.Pass], r.Counts[rehearsal.Break], r.Counts[rehearsal.Unreachable], skipped)
	if tried > 0 {
		fmt.Fprintf(w, "Live score: %d/100 of what was rehearsed works the new way (tabletop agility score: %d/100).\n", r.LiveScore, r.TabletopScore)
	}
	network := 0
	for _, x := range r.Results {
		if strings.HasPrefix(x.Location, "tls://") && x.Outcome != rehearsal.OutsideStaging && x.Outcome != rehearsal.NotRehearsed {
			network++
		}
	}
	if network > 0 {
		fmt.Fprintf(w, "Network: %d endpoint(s) got a handshake offering %s only.\n", network, r.Offer)
	}
	if r.DataFiles > 0 {
		rate := ""
		if r.DataMillis > 0 {
			rate = fmt.Sprintf(" (%.1f MB/s)", float64(r.DataBytes)/1e6/(float64(r.DataMillis)/1000))
		}
		fmt.Fprintf(w, "Stored data: %d file(s), %d bytes, copied into a sandbox; the migration ran there in %d ms%s and verified what it changed.\n", r.DataFiles, r.DataBytes, r.DataMillis, rate)
		state := "unchanged (same SHA-256 before and after)"
		if !r.OriginalsUnchanged {
			state = "CHANGED: check them"
		}
		fmt.Fprintf(w, "Originals: %s. Sandbox removed: %v.\n", state, r.SandboxRemoved)
	}
	fmt.Fprintf(w, "Not rehearsed: %d (work a rehearsal cannot try by itself). Outside staging: %d.\n", r.Counts[rehearsal.NotRehearsed], r.Counts[rehearsal.OutsideStaging])
	tw := tabwriter.NewWriter(w, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "\nOUTCOME\tPATH\tLOCATION\tDETAIL\t")
	for _, x := range r.Results {
		if x.Outcome == rehearsal.OutsideStaging {
			continue
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t\n", x.Outcome, x.Path, x.Location, x.Detail)
	}
	tw.Flush()
}
