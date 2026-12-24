//go:build !rewrap_scanner && !rewrap_finder && !rewrap_agentwatch

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/miteshpant/rewrap/pkg/migrateagent"
)

func init() { register("fix", cmdFix) }

// cmdFix runs the migration agent on a folder: rules first, a model if
// one is configured, every change checked before it is shown or written.
func cmdFix(e *env, args []string) error {
	fs := newFlags(e, "fix")
	write := fs.Bool("write", false, "write the verified changes to the files (default: only show them)")
	jsonOut := fs.Bool("json", false, "print the results as JSON")
	patch := fs.String("patch", "", "also write the verified changes as one unified diff to this file")
	only := fs.String("only", "", "only these files (comma-separated, relative to the folder)")
	model := fs.String("model", os.Getenv("REWRAP_MODEL"), "model name for findings no rule fixes (off unless set; $REWRAP_MODEL)")
	modelURL := fs.String("model-url", os.Getenv("REWRAP_MODEL_URL"), "the model API's base URL, e.g. http://localhost:11434/v1 for Ollama ($REWRAP_MODEL_URL)")
	modelAPI := fs.String("model-api", envOr("REWRAP_MODEL_API", "openai"), "openai (vLLM, Ollama, LM Studio, most services) or anthropic ($REWRAP_MODEL_API)")
	attempts := fs.Int("attempts", 3, "model attempts per finding; each refused attempt is told why")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return exitError{exitUsage, "usage: rewrap fix [flags] <folder>"}
	}
	root := pos[0]
	if fi, err := os.Stat(root); err != nil || !fi.IsDir() {
		return exitError{exitUsage, root + ": not a folder (fix works on a local checkout)"}
	}

	o := migrateagent.Options{Attempts: *attempts, Log: func(f string, a ...any) {
		if !*jsonOut {
			fmt.Fprintf(e.stderr, "  "+f+"\n", a...)
		}
	}}
	if *only != "" {
		o.Only = strings.Split(*only, ",")
	}
	if *model != "" || *modelURL != "" {
		// The key comes from the environment only: never a flag, which
		// would land in shell history and process lists.
		m, err := migrateagent.NewModel(migrateagent.ModelConfig{API: *modelAPI, URL: *modelURL, Model: *model, Key: os.Getenv("REWRAP_MODEL_API_KEY")})
		if err != nil {
			return exitError{exitUsage, "model: " + err.Error() + " (set both --model and --model-url)"}
		}
		o.Model = m
	}

	tasks, err := migrateagent.Tasks(e.ctx, root)
	if err != nil {
		return err
	}
	if !*jsonOut {
		how := "rules only (no model configured)"
		if o.Model != nil {
			how = "rules, then " + o.Model.Name() + " at " + *modelURL
		}
		fmt.Fprintf(e.stderr, "%d findings to fix in %s: %s\n", len(tasks), root, how)
	}
	results := migrateagent.Run(e.ctx, root, tasks, o)

	var diffs bytes.Buffer
	written := 0
	for i, r := range results {
		if r.Status != migrateagent.Fixed {
			continue
		}
		diffs.WriteString(r.Diff)
		if *write {
			if err := writeVerified(root, r); err != nil {
				results[i].Status, results[i].Problems = migrateagent.Failed, append(r.Problems, "not written: "+err.Error())
				continue
			}
			written++
		}
	}
	if *patch != "" && diffs.Len() > 0 {
		if err := os.WriteFile(*patch, diffs.Bytes(), 0o644); err != nil {
			return err
		}
	}
	if *jsonOut {
		if results == nil {
			results = []migrateagent.Result{}
		}
		return json.NewEncoder(e.stdout).Encode(results)
	}

	count := map[string]int{}
	for _, r := range results {
		count[r.Status]++
		fmt.Fprintf(e.stdout, "\n%s  %s", strings.ToUpper(r.Status), r.Path)
		if r.Line > 0 {
			fmt.Fprintf(e.stdout, ":%d", r.Line)
		}
		fmt.Fprintf(e.stdout, "  (%s)\n  finding: %s\n", r.Format, r.Detail)
		if r.By != "" {
			fmt.Fprintf(e.stdout, "  by: %s", r.By)
			if r.Attempts > 0 {
				fmt.Fprintf(e.stdout, ", %d attempt(s)", r.Attempts)
			}
			if r.Redacted > 0 {
				fmt.Fprintf(e.stdout, ", %d secret value(s) withheld from the model", r.Redacted)
			}
			fmt.Fprintln(e.stdout)
		}
		if r.Explanation != "" {
			fmt.Fprintf(e.stdout, "  why: %s\n", strings.Join(wrapText(r.Explanation, 96), "\n       "))
		}
		for _, c := range r.Checks {
			fmt.Fprintf(e.stdout, "  %-7s %s: %s\n", c.Status, c.Name, c.Detail)
		}
		for _, p := range r.NewTests {
			fmt.Fprintf(e.stdout, "  new test: %s\n", p)
		}
		for _, p := range r.Problems {
			fmt.Fprintf(e.stdout, "  problem: %s\n", p)
		}
		if r.Diff != "" && !*write {
			fmt.Fprintf(e.stdout, "\n%s", r.Diff)
		}
	}
	fmt.Fprintf(e.stdout, "\n%d fixed, %d need a person, %d failed", count[migrateagent.Fixed], count[migrateagent.NeedPerson], count[migrateagent.Failed])
	switch {
	case *write:
		fmt.Fprintf(e.stdout, "; %d file(s) written. Review them before you commit.\n", written)
	case count[migrateagent.Fixed] > 0:
		fmt.Fprintln(e.stdout, ". Nothing was written: add --write, or --patch FILE to save the diff.")
	default:
		fmt.Fprintln(e.stdout, ".")
	}
	return nil
}

// writeVerified replaces a file with its verified version, only if the
// file is still what the agent read, keeping its permissions.
func writeVerified(root string, r migrateagent.Result) error {
	p := filepath.Join(root, filepath.FromSlash(r.Path))
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is no longer a regular file", r.Path)
	}
	cur, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	if !bytes.Equal(cur, r.Before) {
		return fmt.Errorf("%s changed since it was read", r.Path)
	}
	// New tests first, never over an existing file.
	for rel, b := range r.NewFiles {
		f, err := os.OpenFile(filepath.Join(root, filepath.FromSlash(rel)), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			return fmt.Errorf("new test %s: %w", rel, err)
		}
		_, werr := f.Write(b)
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			return werr
		}
	}
	tmp := p + ".rewrap-fix.tmp"
	if err := os.WriteFile(tmp, r.After, fi.Mode().Perm()); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
