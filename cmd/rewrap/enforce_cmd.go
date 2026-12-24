//go:build !rewrap_scanner && !rewrap_remediator && !rewrap_finder

package main

// The enforce command: in rewrap-agentwatch and the all-in-one rewrap. It
// writes, from a policy's protected paths, the settings each AI agent
// enforces itself, for an administrator to deploy. It installs nothing.

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/miteshpant/rewrap/pkg/agentwatch"
)

func init() { register("enforce", cmdEnforce) }

func cmdEnforce(e *env, args []string) error {
	fs := newFlags(e, "enforce")
	policyFile := fs.String("policy", "", "the policy whose protected_paths to enforce (required)")
	family := fs.String("agent", "all", "the agent family: "+strings.Join(agentwatch.EnforceFamilies, ", ")+", or all")
	out := fs.String("o", "", "a folder to write each agent's settings file into (default: print them)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *policyFile == "" {
		return exitError{exitUsage, "--policy is required"}
	}
	p, err := agentwatch.LoadPolicy(*policyFile)
	if err != nil {
		return exitError{exitUsage, err.Error()}
	}
	fams := []string{*family}
	if *family == "all" {
		fams = agentwatch.EnforceFamilies
	}
	for _, f := range fams {
		en, err := agentwatch.Enforce(p, f)
		if err != nil {
			return exitError{exitUsage, err.Error()}
		}
		where := make([]string, 0, len(en.Where))
		for os, path := range en.Where {
			where = append(where, os+": "+path)
		}
		sort.Strings(where)
		if *out != "" {
			dir := filepath.Join(*out, en.Family)
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(dir, en.File), []byte(en.Content), 0o644); err != nil {
				return err
			}
			fmt.Fprintf(e.stdout, "%s (%s): %s\n  deploy to %s\n  %s\n", en.Name, en.Strength, filepath.Join(dir, en.File), strings.Join(where, "; "), en.Limits)
			continue
		}
		fmt.Fprintf(e.stdout, "# %s (%s): %s\n# deploy to %s\n# %s\n%s\n", en.Name, en.Strength, en.File, strings.Join(where, "; "), en.Limits, en.Content)
	}
	return nil
}
