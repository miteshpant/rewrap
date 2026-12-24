// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/fix"
	"github.com/miteshpant/rewrap/pkg/migrateagent"
	"github.com/miteshpant/rewrap/pkg/scan"
)

func detect(path, body string) *scan.Finding {
	return scan.Detect(path, []byte(body), scan.Options{})
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: cryptomigrate gen|check|score [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "gen":
		fs := flag.NewFlagSet("gen", flag.ExitOnError)
		out := fs.String("o", "bench/cryptomigrate", "where to write the tasks (replaced)")
		fs.Parse(os.Args[2:])
		var n int
		if n, err = generate(*out); err == nil {
			fmt.Printf("%d tasks written to %s\n", n, *out)
		}
	case "check":
		err = check(os.Args[2:])
	case "score":
		err = score(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "cryptomigrate:", err)
		os.Exit(1)
	}
}

// check proves the benchmark itself: every task's repo fails its checks
// (there is something to fix) and its reference solution passes them.
func check(args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	dir := fs.String("tasks", "bench/cryptomigrate", "the tasks")
	only := fs.String("only", "", "only task IDs with this prefix")
	fs.Parse(args)
	tasks, err := loadTasks(*dir)
	if err != nil {
		return err
	}
	ctx := context.Background()
	var bad []string
	for _, t := range tasks {
		if !strings.HasPrefix(t.ID, *only) {
			continue
		}
		for _, side := range []string{"repo", "solution"} {
			work, err := os.MkdirTemp("", "cmb-")
			if err != nil {
				return err
			}
			copyTree(filepath.Join(t.dir, side), work)
			o := t.Verify(ctx, work)
			os.RemoveAll(work)
			if ok := passed(o); ok != (side == "solution") {
				bad = append(bad, fmt.Sprintf("%s: the %s %s its checks: %s", t.ID, side, map[bool]string{true: "passes", false: "fails"}[ok], why(o)))
			}
		}
	}
	if len(bad) > 0 {
		return errors.New(strings.Join(bad, "\n"))
	}
	fmt.Printf("%d tasks: every repo fails its checks and every reference solution passes\n", len(tasks))
	return nil
}

func why(o []Outcome) string {
	var w []string
	for _, x := range o {
		if !x.OK {
			w = append(w, x.Kind+": "+x.Why)
		}
	}
	if len(w) == 0 {
		return "all passed"
	}
	return strings.Join(w, "; ")
}

// Result is one task's score.
type Result struct {
	ID       string    `json:"id"`
	Type     string    `json:"type"`
	Platform string    `json:"platform"`
	Solved   bool      `json:"solved"`
	Skipped  bool      `json:"skipped,omitempty"` // the solver made no change
	Checks   []Outcome `json:"checks,omitempty"`
	Seconds  float64   `json:"seconds"`
}

// agentModel is the model the agent solver uses (nil: rules only).
var agentModel migrateagent.Model

func solveAgent(ctx context.Context, work string, m migrateagent.Model) error {
	tasks, err := migrateagent.Tasks(ctx, work)
	if err != nil {
		return err
	}
	// The harness already runs the hidden tests without a sandbox, so the
	// agent's own checks run where no sandbox exists too; run the benchmark
	// where you would run the model's code.
	for _, r := range migrateagent.Run(ctx, work, tasks, migrateagent.Options{Model: m, AllowUnsandboxed: true}) {
		if r.Status == migrateagent.Fixed {
			if err := os.WriteFile(filepath.Join(work, filepath.FromSlash(r.Path)), r.After, 0o644); err != nil {
				return err
			}
			for p, b := range r.NewFiles {
				if err := os.WriteFile(filepath.Join(work, filepath.FromSlash(p)), b, 0o644); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// solve runs a solver on a copy of a task's repo.
func solve(ctx context.Context, solver, cmdTmpl string, t *Task, work string) error {
	switch {
	case cmdTmpl != "":
		taskJSON := filepath.Join(t.dir, "task.json")
		line := strings.NewReplacer("{task}", taskJSON, "{repo}", work).Replace(cmdTmpl)
		ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "sh", "-c", line)
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		return cmd.Run()
	case solver == "rules":
		return filepath.WalkDir(work, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(work, p)
			e, err := fix.Rules(rel, b)
			if errors.Is(err, fix.ErrNoRule) {
				return nil
			}
			if err != nil {
				return nil // a rule that could not finish changes nothing
			}
			return os.WriteFile(p, e.After, 0o644)
		})
	case solver == "agent":
		// The migration agent: rules, then the model named by
		// REWRAP_MODEL, REWRAP_MODEL_URL (and REWRAP_MODEL_API,
		// REWRAP_MODEL_API_KEY), each change verified by the agent itself
		// before the benchmark's own checks.
		return solveAgent(ctx, work, agentModel)
	case solver == "none":
		return nil
	case solver == "reference":
		os.RemoveAll(work)
		return copyTree(filepath.Join(t.dir, "solution"), work)
	}
	return fmt.Errorf("unknown solver %q (rules, agent, none, reference, or -solver-cmd)", solver)
}

// run scores a solver on tasks.
func run(ctx context.Context, tasks []*Task, solver, cmdTmpl string) ([]Result, error) {
	var results []Result
	for _, t := range tasks {
		work, err := os.MkdirTemp("", "cmb-")
		if err != nil {
			return nil, err
		}
		copyTree(filepath.Join(t.dir, "repo"), work)
		start := time.Now()
		r := Result{ID: t.ID, Type: t.Type, Platform: t.Platform}
		if err := solve(ctx, solver, cmdTmpl, t, work); err != nil {
			r.Checks = []Outcome{{Kind: "solver", Why: err.Error()}}
		} else if changedLines(filepath.Join(t.dir, "repo"), work) == 0 {
			r.Skipped = true
		} else {
			r.Checks = t.Verify(ctx, work)
			r.Solved = passed(r.Checks)
		}
		r.Seconds = time.Since(start).Seconds()
		os.RemoveAll(work)
		results = append(results, r)
	}
	return results, nil
}

func score(args []string) error {
	fs := flag.NewFlagSet("score", flag.ExitOnError)
	dir := fs.String("tasks", "bench/cryptomigrate", "the tasks")
	solver := fs.String("solver", "rules", "rules, agent (rules then the model in $REWRAP_MODEL at $REWRAP_MODEL_URL), none or reference")
	cmdTmpl := fs.String("solver-cmd", "", "a command that fixes {repo} for {task} (task.json); overrides -solver")
	out := fs.String("o", "", "write per-task results as JSON here")
	floor := fs.String("min", "", "fail if a type scores below this, e.g. config=0.8,library=0.5")
	only := fs.String("only", "", "only task IDs with this prefix")
	fs.Parse(args)
	if *solver == "agent" {
		m, err := migrateagent.NewModel(migrateagent.ModelConfig{API: os.Getenv("REWRAP_MODEL_API"), URL: os.Getenv("REWRAP_MODEL_URL"),
			Model: os.Getenv("REWRAP_MODEL"), Key: os.Getenv("REWRAP_MODEL_API_KEY")})
		switch {
		case err == nil:
			agentModel = m
		case errors.Is(err, migrateagent.ErrNoModel):
			fmt.Fprintln(os.Stderr, "no model set (REWRAP_MODEL, REWRAP_MODEL_URL): the agent runs its rules only")
		default:
			return err
		}
	}
	tasks, err := loadTasks(*dir)
	if err != nil {
		return err
	}
	var sel []*Task
	for _, t := range tasks {
		if strings.HasPrefix(t.ID, *only) {
			sel = append(sel, t)
		}
	}
	results, err := run(context.Background(), sel, *solver, *cmdTmpl)
	if err != nil {
		return err
	}

	type tally struct{ solved, total int }
	by := map[string]*tally{}
	for _, r := range results {
		for _, k := range []string{r.Type, "all"} {
			if by[k] == nil {
				by[k] = &tally{}
			}
			by[k].total++
			if r.Solved {
				by[k].solved++
			}
		}
	}
	name := *solver
	if *cmdTmpl != "" {
		name = "command"
	}
	fmt.Printf("CryptoMigrateBench v0, solver %s\n\n%-9s %7s %7s %7s\n", name, "TYPE", "SOLVED", "TASKS", "SCORE")
	var keys []string
	for k := range by {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] != "all" && (keys[j] == "all" || keys[i] < keys[j]) })
	for _, k := range keys {
		t := by[k]
		fmt.Printf("%-9s %7d %7d %6.0f%%\n", k, t.solved, t.total, 100*float64(t.solved)/float64(t.total))
	}
	for _, r := range results {
		if !r.Solved && !r.Skipped {
			fmt.Printf("\nnot solved %s: %s", r.ID, why(r.Checks))
		}
	}
	fmt.Println()
	if *out != "" {
		b, _ := json.MarshalIndent(results, "", "  ")
		if err := os.WriteFile(*out, append(b, '\n'), 0o644); err != nil {
			return err
		}
	}
	if *floor != "" {
		for _, kv := range strings.Split(*floor, ",") {
			k, v, _ := strings.Cut(kv, "=")
			var want float64
			fmt.Sscanf(v, "%g", &want)
			t := by[k]
			if t == nil || float64(t.solved)/float64(t.total) < want {
				got := 0.0
				if t != nil {
					got = float64(t.solved) / float64(t.total)
				}
				return fmt.Errorf("%s scored %.0f%%, below the floor of %.0f%%", k, 100*got, 100*want)
			}
		}
	}
	return nil
}
