//go:build !rewrap_agentwatch

package main

// Helpers shared by the binaries that read or fix cryptography: common
// flags, scan output and Kubernetes access. rewrap-agentwatch has none of
// them, so it links no scanner code (scripts/check-split.sh).

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"text/tabwriter"
	"unicode/utf8"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/k8sscan"
	"github.com/miteshpant/rewrap/pkg/misuse"
	"github.com/miteshpant/rewrap/pkg/policy"
	"github.com/miteshpant/rewrap/pkg/report"
	"github.com/miteshpant/rewrap/pkg/scan"
)

type common struct{ keyring, policies, kms *string }

func addCommon(fs *flag.FlagSet) common {
	return common{
		keyring:  fs.String("keyring", "", "keyring file (default $REWRAP_KEYRING, else ~/.rewrap/keyring.json)"),
		policies: fs.String("policies", "", "JSON policy file merged over the built-in policies"),
		kms:      fs.String("kms-config", os.Getenv("REWRAP_KMS_CONFIG"), "JSON file configuring KMS providers (vault, aws, gcp, azure)"),
	}
}

func (c common) policySet() (*policy.Set, error) {
	if *c.policies == "" {
		return policy.Builtin(), nil
	}
	return policy.Load(*c.policies)
}

func emit(e *env, res *scan.Result, format, out string) error {
	return emitAs(e, res, format, out, "Scanned")
}

// emitAs is emit for a command that does not scan: verb says what it did
// ("Converted the scan of", "Imported"), so its summary does not claim a
// scan (TR-10).
func emitAs(e *env, res *scan.Result, format, out, verb string) error {
	if format == "" && out != "" {
		format = report.FormatForPath(out)
	}
	if format == "" {
		summaryAs(e.stdout, res, verb)
		return nil
	}
	w, commit, err := openOut(e, out)
	if err != nil {
		return err
	}
	err = report.Write(w, format, res)
	if cerr := commit(err == nil); err == nil {
		err = cerr
	}
	if err == nil && out != "" {
		fmt.Fprintf(e.stderr, "%s %s, %d quantum-vulnerable, score %d/100. Report: %s\n",
			verb, counted(res), res.Summary.QuantumVulnerable, res.Score, out)
	}
	return err
}

var reLogLocations = regexp.MustCompile(`^traffic logs: (\d+) log locations$`)

func summary(w io.Writer, res *scan.Result) { summaryAs(w, res, "Scanned") }

func summaryAs(w io.Writer, res *scan.Result, verb string) {
	s := res.Summary
	if len(res.Findings) > 0 && s.ByFormat[misuse.FormatMisuse]+s.ByFormat[misuse.FormatMisusePython]+s.ByFormat[misuse.FormatMisuseJava] == len(res.Findings) || (len(res.Findings) == 0 && strings.HasSuffix(res.Tool, "misuse")) {
		// TR-22: the languages are what was checked, not one file's.
		fmt.Fprintf(w, "Checked %s for misuse in Go, Python and Java: %s, %s (critical %d, high %d, medium %d)\n\n", res.Source, plural(s.Objects, "source file"), plural(s.Findings, "finding"),
			s.ByRisk["critical"], s.ByRisk["high"], s.ByRisk["medium"])
		summaryTable(w, res)
		return
	}
	src := printable(res.Source)
	if m := reLogLocations.FindStringSubmatch(src); m != nil {
		// TR-21: not "traffic logs: 4 log locations: 4 log files". The
		// source name itself is kept: the server knows the source by it.
		src = "traffic logs in " + m[1] + " locations"
	}
	fmt.Fprintf(w, "%s %s: %s, %d quantum-vulnerable\n", verb, src, counted(res), s.QuantumVulnerable)
	switch res.Assessment {
	case scan.AssessmentNone:
		fmt.Fprintf(w, "Not assessed: nothing could be read (%d errors). This is not a clean result.\n\n", s.Errors)
	case scan.AssessmentPartial:
		fmt.Fprintf(w, "Exposure score: %d/100  (critical %d, high %d, medium %d, low %d)\nIncomplete evidence: %s.\n\n",
			res.Score, s.ByRisk["critical"], s.ByRisk["high"], s.ByRisk["medium"], s.ByRisk["low"], res.Gaps())
	default:
		fmt.Fprintf(w, "Exposure score: %d/100  (critical %d, high %d, medium %d, low %d)\n\n",
			res.Score, s.ByRisk["critical"], s.ByRisk["high"], s.ByRisk["medium"], s.ByRisk["low"])
	}
	if res.Assessment != scan.AssessmentComplete && len(res.ErrorList) > 0 {
		// The reasons, not only their number: a wrong path, missing
		// credentials or an unreachable host is then plain to see.
		for i, msg := range res.ErrorList {
			if i == 3 {
				fmt.Fprintf(w, "  … and %d more (all of them in the JSON report)\n", len(res.ErrorList)-3)
				break
			}
			fmt.Fprintf(w, "  error: %s\n", printable(msg))
		}
		fmt.Fprintln(w)
	}
	if len(res.Skipped) > 0 {
		for i, msg := range res.Skipped {
			if i == 3 {
				fmt.Fprintf(w, "  … and %d more (all of them in the JSON report)\n", len(res.Skipped)-3)
				break
			}
			fmt.Fprintf(w, "  not read in full: %s\n", printable(msg))
		}
		fmt.Fprintln(w)
	}
	if n := len(res.ExcludedDirs); n > 0 {
		fmt.Fprintf(w, "Skipped %d %s by name (%s); --all-dirs includes them.\n\n", n, map[bool]string{true: "directory", false: "directories"}[n == 1], excludedNames(res.ExcludedDirs))
	}
	if res.Assessment != scan.AssessmentNone {
		if why := scan.ScoreReason(s); why != "" {
			fmt.Fprintf(w, "%s\n\n", why)
		}
	}
	summaryTable(w, res)
}

func summaryTable(w io.Writer, res *scan.Result) {
	if len(res.Findings) == 0 {
		fmt.Fprintln(w, "No findings.")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "RISK\tFORMAT\tALGORITHMS\tLOCATION")
	for _, f := range res.Findings {
		var names []string
		for _, a := range f.Algorithms {
			names = append(names, a.Name)
		}
		loc := f.Location
		// In the table, a path under the scanned folder is shown relative
		// to it (the JSON report keeps the full path).
		if rel, ok := strings.CutPrefix(loc, strings.TrimSuffix(res.Source, string(os.PathSeparator))+string(os.PathSeparator)); ok && res.Source != "" && filepath.IsAbs(res.Source) {
			loc = rel
		}
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", loc, f.Line)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", f.Risk, printable(f.Format), printable(strings.Join(names, ", ")), printable(loc))
	}
	tw.Flush()
	fmt.Fprintln(w, "\nAdd -o report.html for a shareable report (or -o report.sarif for code scanning).")
}

// emitCloud writes a cloud inventory and applies the --fail-on gate.
func emitCloud(e *env, res *scan.Result, format, out, failOn string) error {
	if err := emit(e, res, format, out); err != nil {
		return err
	}
	if err := applyGate(e, res, failOn); err != nil {
		return err
	}
	return nil
}

// loadK8s finds a cluster's settings: the pod's service account, a JSON
// kubeconfig read directly, or kubectl's view of a YAML one.
func loadK8s(ctx context.Context, inCluster bool, kubeconfig, kctx string) (*k8sscan.Config, error) {
	if inCluster {
		return k8sscan.LoadInCluster()
	}
	if kubeconfig != "" {
		if b, err := os.ReadFile(kubeconfig); err == nil && strings.HasPrefix(strings.TrimSpace(string(b)), "{") {
			return k8sscan.ParseKubeconfig(b, kctx)
		}
	}
	return k8sscan.LoadKubectl(ctx, kubeconfig, kctx)
}

// counted says what was read and what was found in it: "83 objects, 62 with
// cryptography". Where one object holds many findings (a log file names
// many endpoints, an archive holds many keys) the second count would read
// as larger than the first, so it is given as findings instead: "4 log
// files, 11 findings".
func counted(res *scan.Result) string {
	s := res.Summary
	noun := "object"
	if strings.HasPrefix(res.Source, "traffic logs:") {
		noun = "log file"
	}
	if s.Findings > s.Objects {
		return plural(s.Objects, noun) + ", " + plural(s.Findings, "finding")
	}
	return fmt.Sprintf("%s, %d with cryptography", plural(s.Objects, noun), s.Findings)
}

// applyGate is --fail-on. It counts every finding, including those
// --min-risk leaves out of the listing, and a scan that could read
// nothing fails it: no evidence is not a pass.
func applyGate(e *env, res *scan.Result, failOn string) error {
	if failOn == "" || res == nil {
		return nil
	}
	gate, err := algo.ParseRisk(failOn)
	if err != nil {
		return err
	}
	switch res.Assessment {
	case scan.AssessmentNone:
		return exitError{exitGate, fmt.Sprintf("nothing could be assessed (%d errors): --fail-on does not pass a scan without evidence (exit %d)", res.Summary.Errors, exitGate)}
	case scan.AssessmentPartial:
		fmt.Fprintf(e.stderr, "warning: incomplete evidence (%s); --fail-on judged only what was read\n", res.Gaps())
	}
	for _, r := range []algo.Risk{algo.RiskCritical, algo.RiskHigh, algo.RiskMedium, algo.RiskLow} {
		if r >= gate && res.Summary.ByRisk[r.String()] > 0 {
			return exitError{exitGate, fmt.Sprintf("findings at or above %q risk (exit %d)", gate, exitGate)}
		}
	}
	for _, f := range res.Findings { // risk none can still be gated on with --fail-on none
		if f.Risk >= gate {
			return exitError{exitGate, fmt.Sprintf("findings at or above %q risk (exit %d)", gate, exitGate)}
		}
	}
	return nil
}

// excludedNames lists the distinct names of excluded directories, at most
// four: ".git, node_modules".
func excludedNames(dirs []string) string {
	var names []string
	seen := map[string]bool{}
	for _, d := range dirs {
		n := filepath.Base(d)
		if !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	if len(names) > 4 {
		names = append(names[:4], "…")
	}
	return strings.Join(names, ", ")
}

// printable makes text from scanned content (file and archive member
// names, banners) safe for a terminal: control characters (escape
// sequences, carriage returns, tabs that would break the table) and
// Unicode direction overrides are written as \x1b or \u202e, so a file
// name cannot rewrite or hide what the report shows.
func printable(s string) string {
	ok := true
	for _, r := range s {
		if unsafeRune(r) || r == utf8.RuneError {
			ok = false
			break
		}
	}
	if ok {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == utf8.RuneError:
			b.WriteString(`\ufffd`)
		case r < 0x80 && unsafeRune(r):
			fmt.Fprintf(&b, `\x%02x`, r)
		case unsafeRune(r):
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func unsafeRune(r rune) bool {
	return r < 0x20 || r == 0x7f || r >= 0x80 && r < 0xa0 || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 || r == 0x200e || r == 0x200f || r == 0x061c
}
