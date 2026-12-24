//go:build !rewrap_scanner && !rewrap_finder && !rewrap_agentwatch

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/migrateagent"
	"github.com/miteshpant/rewrap/pkg/prwriter"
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
	allowUnverified := fs.Bool("allow-unverified", false, "also write or open a model's changes whose tests could not run (shown as UNVERIFIED)")
	allowUnsandboxed := fs.Bool("allow-unsandboxed", false, "run a model's tests even where no sandbox (Linux user namespaces) can cut the network and hide home folders")
	runbook := fs.String("runbook", "", "also write a Markdown runbook for what no file edit can fix: stored data to re-encrypt and certificates and keys to reissue")
	pr := fs.Bool("pr", false, "open the verified changes as pull/merge requests, one per CODEOWNERS owner (token in $REWRAP_GITHUB_TOKEN or $REWRAP_GITLAB_TOKEN); never merges")
	draft := fs.Bool("draft", false, "with --pr: open drafts")
	onePR := fs.Bool("one-pr", false, "with --pr: one request for every change, not one per owner")
	base := fs.String("base", "", "with --pr: the branch to target (default: the remote's default branch)")
	remote := fs.String("remote", "origin", "with --pr: the git remote to push the new branch to")
	forgeKind := fs.String("forge", "", "with --pr: github or gitlab (default: from the remote's host)")
	forgeAPI := fs.String("forge-api", "", "with --pr: the API base, for GitHub Enterprise or self-hosted GitLab (e.g. https://gitlab.example.com/api/v4)")
	forgeRepo := fs.String("forge-repo", "", "with --pr: owner/name (default: from the remote's URL)")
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

	o := migrateagent.Options{Attempts: *attempts, AllowUnsandboxed: *allowUnsandboxed, Log: func(f string, a ...any) {
		if !*jsonOut {
			fmt.Fprint(e.stderr, migrateagent.TerminalSafe(fmt.Sprintf("  "+f, a...))+"\n")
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

	// Check --pr before any work, so a missing token fails fast.
	var forge prwriter.Forge
	if *pr {
		if *write {
			return exitError{exitUsage, "--pr and --write: choose one (--pr leaves your checkout as it is)"}
		}
		ru, err := prwriter.RemoteURL(e.ctx, root, *remote)
		if err != nil {
			return exitError{exitUsage, "--pr: " + err.Error()}
		}
		fc, err := prwriter.FromRemote(ru, prwriter.ForgeConfig{Kind: *forgeKind, API: *forgeAPI, Repo: *forgeRepo})
		if err != nil {
			return exitError{exitUsage, "--pr: " + err.Error()}
		}
		fc.Token = os.Getenv("REWRAP_GITHUB_TOKEN")
		if fc.Kind == "gitlab" {
			fc.Token = os.Getenv("REWRAP_GITLAB_TOKEN")
		}
		if forge, err = prwriter.NewForge(fc); err != nil {
			return exitError{exitUsage, "--pr: " + err.Error()}
		}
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
	if *allowUnverified {
		// Chosen by the person running it: unverified changes go out too,
		// and say so in the pull request.
		for i := range results {
			if results[i].Status == migrateagent.Unverified {
				results[i].Status = migrateagent.Fixed
				results[i].Problems = append(results[i].Problems, "unverified: its tests did not run; written because of --allow-unverified")
			}
		}
	}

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
	var opened []prwriter.Opened
	if forge != nil {
		opened, err = prwriter.Write(e.ctx, prwriter.Options{Root: root, Remote: *remote, Base: *base, Draft: *draft, OnePR: *onePR, Forge: forge}, results)
		if err != nil {
			return err
		}
	}
	if *runbook != "" {
		fs, err := migrateagent.RunbookFindings(e.ctx, root)
		if err != nil {
			return err
		}
		if err := os.WriteFile(*runbook, []byte(migrateagent.RunbookWith(root, fs, time.Now(), runbookOptions())), 0o644); err != nil {
			return err
		}
		if !*jsonOut {
			fmt.Fprintf(e.stderr, "runbook for %d stored-data, certificate and key findings written to %s\n", len(fs), *runbook)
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
		if forge != nil {
			return json.NewEncoder(e.stdout).Encode(map[string]any{"results": results, "requests": opened})
		}
		return json.NewEncoder(e.stdout).Encode(results)
	}

	// Everything below may hold text from the repository or a model:
	// control characters are shown, never sent to the terminal.
	out := termWriter{e.stdout}
	count := map[string]int{}
	for _, r := range results {
		count[r.Status]++
		fmt.Fprintf(out, "\n%s  %s", strings.ToUpper(r.Status), r.Path)
		if r.Line > 0 {
			fmt.Fprintf(out, ":%d", r.Line)
		}
		fmt.Fprintf(out, "  (%s)\n  finding: %s\n", r.Format, r.Detail)
		if r.By != "" {
			fmt.Fprintf(out, "  by: %s", r.By)
			if r.Attempts > 0 {
				fmt.Fprintf(out, ", %d attempt(s)", r.Attempts)
			}
			if r.Redacted > 0 {
				fmt.Fprintf(out, ", %d secret value(s) withheld from the model", r.Redacted)
			}
			fmt.Fprintln(out)
		}
		if r.Explanation != "" {
			fmt.Fprintf(out, "  why: %s\n", strings.Join(wrapText(r.Explanation, 96), "\n       "))
		}
		for _, c := range r.Checks {
			fmt.Fprintf(out, "  %-7s %s: %s\n", c.Status, c.Name, c.Detail)
		}
		for _, p := range r.NewTests {
			fmt.Fprintf(out, "  new test: %s\n", p)
		}
		for _, p := range r.Problems {
			fmt.Fprintf(out, "  problem: %s\n", p)
		}
		if r.Diff != "" && !*write && forge == nil {
			fmt.Fprintf(out, "\n%s", r.Diff)
		}
	}
	if forge != nil {
		for _, op := range opened {
			switch {
			case op.Error != "":
				fmt.Fprintf(out, "\nnot opened (%s): %s\n", strings.Join(op.Files, ", "), op.Error)
			case op.Existed:
				fmt.Fprintf(out, "\nalready open: %s  (%s)\n", op.URL, strings.Join(op.Files, ", "))
			default:
				fmt.Fprintf(out, "\nopened: %s  branch %s  owners %s  (%s)\n", op.URL, op.Branch, strings.Join(op.Owners, " "), strings.Join(op.Files, ", "))
			}
		}
	}
	fmt.Fprintf(out, "\n%d fixed, %d need a person, %d failed", count[migrateagent.Fixed], count[migrateagent.NeedPerson], count[migrateagent.Failed])
	if n := count[migrateagent.Unverified]; n > 0 {
		fmt.Fprintf(out, ", %d unverified (their tests did not run: not written; --allow-unverified writes them)", n)
	}
	switch {
	case forge != nil:
		fmt.Fprintln(out, "; your checkout was not changed. Rewrap never merges: review each request.")
	case *write:
		fmt.Fprintf(out, "; %d file(s) written. Review them before you commit.\n", written)
	case count[migrateagent.Fixed] > 0:
		fmt.Fprintln(out, ". Nothing was written: add --write, or --patch FILE to save the diff.")
	default:
		fmt.Fprintln(out, ".")
	}
	return nil
}

// writeVerified replaces a file with its verified version, only if the
// file is still what the agent read, keeping its permissions.
func writeVerified(root string, r migrateagent.Result) error {
	if err := migrateagent.SafeParents(root, r.Path); err != nil {
		return err
	}
	for rel := range r.NewFiles {
		// A folder on the way may have become a link since the gate ran.
		if err := migrateagent.SafeParents(root, rel); err != nil {
			return fmt.Errorf("new test %s: %w", rel, err)
		}
	}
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

// runbookOptions: the all-in-one binary runs every command in the
// runbook; rewrap-remediator's runbook names rewrap-scanner for scans.
func runbookOptions() migrateagent.RunbookOptions {
	if progName == "rewrap" {
		return migrateagent.RunbookOptions{Program: progName}
	}
	return migrateagent.RunbookOptions{}
}

// termWriter shows control characters and hidden Unicode marks as
// visible escapes. Each write is a whole string, so no character is split.
type termWriter struct{ w io.Writer }

func (t termWriter) Write(p []byte) (int, error) {
	if _, err := io.WriteString(t.w, migrateagent.TerminalSafe(string(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
