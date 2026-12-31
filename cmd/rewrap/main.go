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
	"regexp"
	"strconv"
	"strings"
	"sync"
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

var reHint = regexp.MustCompile(`\brewrap (pqcheck|scan|remediate)\b`)

// hint rewrites "rewrap <command>" in a hint for the program that runs it:
// this one when it has the command, else rewrap-scanner, which has pqcheck
// and scan (TR-9).
func hint(s string) string {
	return reHint.ReplaceAllStringFunc(s, func(m string) string {
		cmd := strings.TrimPrefix(m, "rewrap ")
		if _, ok := commands[cmd]; ok {
			return progName + " " + cmd
		}
		return "rewrap-scanner " + cmd
	})
}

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
