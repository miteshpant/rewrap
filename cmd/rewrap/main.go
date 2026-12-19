// Command rewrap finds quantum-vulnerable encryption and upgrades it.
//
// One source tree builds three binaries (docs/binaries.md):
//
//	go build ./cmd/rewrap                                  # rewrap: every command
//	go build -tags rewrap_scanner -o rewrap-scanner ./cmd/rewrap        # read-only
//	go build -tags rewrap_remediator -o rewrap-remediator ./cmd/rewrap  # keys and fixes
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/k8sscan"
	"github.com/miteshpant/rewrap/pkg/keyring"
	"github.com/miteshpant/rewrap/pkg/misuse"
	"github.com/miteshpant/rewrap/pkg/policy"
	"github.com/miteshpant/rewrap/pkg/report"
	"github.com/miteshpant/rewrap/pkg/scan"
)

// Exit codes.
const (
	exitOK    = 0
	exitErr   = 1
	exitUsage = 2
	exitGate  = 3 // scan --fail-on threshold reached
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

type env struct {
	stdin          io.Reader
	stdout, stderr io.Writer
	ctx            context.Context
}

type command func(e *env, args []string) error

// commands holds this binary's commands. Each file registers its own, and
// build tags decide which files a binary has (variant_*.go).
var commands = map[string]command{}

func register(name string, c command) { commands[name] = c }

type exitError struct {
	code int
	msg  string
}

func (e exitError) Error() string { return e.msg }

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(stderr, usage)
		if len(args) == 0 {
			return exitUsage
		}
		return exitOK
	}
	cmd, ok := commands[args[0]]
	if !ok {
		fmt.Fprintf(stderr, "%s: unknown command %q\n\n%s", progName, args[0], usage)
		return exitUsage
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	err := cmd(&env{stdin: stdin, stdout: stdout, stderr: stderr, ctx: ctx}, args[1:])
	var ee exitError
	switch {
	case err == nil:
		return exitOK
	case errors.Is(err, flag.ErrHelp):
		return exitOK
	case errors.As(err, &ee):
		if ee.msg != "" {
			fmt.Fprintf(stderr, "%s: %s\n", progName, ee.msg)
		}
		return ee.code
	}
	fmt.Fprintf(stderr, "%s: %v\n", progName, err)
	return exitErr
}

// parse parses flags that may appear before or after positional arguments.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return pos, nil
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func newFlags(e *env, name string) *flag.FlagSet {
	fs := flag.NewFlagSet(progName+" "+name, flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	if flagSets != nil {
		flagSets.Store(name, fs) // for the compatibility test
	}
	return fs
}

// flagSets records every command's flags when set (tests only).
var flagSets *sync.Map

type common struct{ keyring, policies, kms *string }

func addCommon(fs *flag.FlagSet) common {
	return common{
		keyring:  fs.String("keyring", keyring.DefaultPath(), "keyring file"),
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
	if format == "" && out != "" {
		format = report.FormatForPath(out)
	}
	if format == "" {
		summary(e.stdout, res)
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
		fmt.Fprintf(e.stderr, "Scanned %s: %d with cryptography, %d quantum-vulnerable, score %d/100. Report: %s\n",
			plural(res.Summary.Objects, "object"), res.Summary.Findings, res.Summary.QuantumVulnerable, res.Score, out)
	}
	return err
}

func summary(w io.Writer, res *scan.Result) {
	s := res.Summary
	if len(res.Findings) > 0 && s.ByFormat[misuse.FormatMisuse]+s.ByFormat[misuse.FormatMisusePython]+s.ByFormat[misuse.FormatMisuseJava] == len(res.Findings) || (len(res.Findings) == 0 && strings.HasSuffix(res.Tool, "misuse")) {
		fmt.Fprintf(w, "Checked %s: %d source files (Go, Python, Java), %d findings (critical %d, high %d, medium %d)\n\n", res.Source, s.Objects, s.Findings,
			s.ByRisk["critical"], s.ByRisk["high"], s.ByRisk["medium"])
		summaryTable(w, res)
		return
	}
	fmt.Fprintf(w, "Scanned %s: %s, %d with cryptography, %d quantum-vulnerable\n", res.Source, plural(s.Objects, "object"), s.Findings, s.QuantumVulnerable)
	switch res.Assessment {
	case scan.AssessmentNone:
		fmt.Fprintf(w, "Not assessed: nothing could be read (%d errors). This is not a clean result.\n\n", s.Errors)
	case scan.AssessmentPartial:
		fmt.Fprintf(w, "Exposure score: %d/100  (critical %d, high %d, medium %d, low %d)\nIncomplete evidence: %d of %d objects could not be read%s.\n\n",
			res.Score, s.ByRisk["critical"], s.ByRisk["high"], s.ByRisk["medium"], s.ByRisk["low"], s.Errors, s.Objects, map[bool]string{true: ", and the scan was truncated"}[res.Truncated])
	default:
		fmt.Fprintf(w, "Exposure score: %d/100  (critical %d, high %d, medium %d, low %d)\n\n",
			res.Score, s.ByRisk["critical"], s.ByRisk["high"], s.ByRisk["medium"], s.ByRisk["low"])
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
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", loc, f.Line)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", f.Risk, f.Format, strings.Join(names, ", "), loc)
	}
	tw.Flush()
	fmt.Fprintln(w, "\nAdd -o report.html for a shareable report (or -o report.sarif for code scanning).")
}

// emitCloud writes a cloud inventory and applies the --fail-on gate.
func emitCloud(e *env, res *scan.Result, format, out, failOn string) error {
	if err := emit(e, res, format, out); err != nil {
		return err
	}
	if failOn != "" {
		gate, err := algo.ParseRisk(failOn)
		if err != nil {
			return err
		}
		for _, f := range res.Findings {
			if f.Risk >= gate {
				return exitError{exitGate, fmt.Sprintf("findings at or above %q risk (exit %d)", gate, exitGate)}
			}
		}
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

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }

func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// readSecretFile reads a password from a file (first line, without its
// line ending) or, when no file is named, from an environment variable.
// Passwords are never taken as command-line arguments: those are visible
// to other users in the process list.
func readSecretFile(path, envVar string) ([]byte, error) {
	if path == "" {
		if envVar != "" {
			return []byte(os.Getenv(envVar)), nil
		}
		return nil, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	line, _, _ := strings.Cut(string(b), "\n")
	line = strings.TrimSuffix(line, "\r")
	if line == "" {
		return nil, fmt.Errorf("%s: empty password", path)
	}
	return []byte(line), nil
}

// secrecyFlag defines --secrecy-years, refusing a negative number of years
// (QA SCAN-21).
func secrecyFlag(fs *flag.FlagSet, def int, usage string) *int {
	v := def
	fs.Func("secrecy-years", usage+fmt.Sprintf(" (default %d)", def), func(s string) error {
		n, err := strconv.Atoi(s)
		if err != nil {
			return err
		}
		if n < 0 {
			return fmt.Errorf("must be 0 or more years, not %d", n)
		}
		v = n
		return nil
	})
	return &v
}

// plural writes "1 object", "2 objects".
func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

func openIn(e *env, pos []string) (io.ReadCloser, error) {
	if len(pos) == 0 || pos[0] == "-" {
		return io.NopCloser(e.stdin), nil
	}
	return os.Open(pos[0])
}

func openOut(e *env, path string) (io.Writer, func(ok bool) error, error) {
	if path == "" || path == "-" {
		return e.stdout, func(bool) error { return nil }, nil
	}
	// Private (0600) until complete, and removed on every failure: for
	// decrypt it holds plaintext (QA MIG-11).
	tmp, err := os.CreateTemp(dirOf(path), ".rewrap-out-*")
	if err != nil {
		return nil, nil, err
	}
	return tmp, func(ok bool) error {
		cerr := tmp.Close()
		if !ok {
			return os.Remove(tmp.Name())
		}
		if cerr == nil {
			cerr = os.Rename(tmp.Name(), path)
		}
		if cerr != nil {
			os.Remove(tmp.Name())
		}
		return cerr
	}, nil
}

func dirOf(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[:i+1]
	}
	return "."
}
