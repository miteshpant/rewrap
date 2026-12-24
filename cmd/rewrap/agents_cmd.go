//go:build !rewrap_scanner && !rewrap_remediator && !rewrap_finder

package main

// The agents command: in rewrap-agentwatch and the all-in-one rewrap. It
// reads agent configuration files and the process list, and keeps metadata
// only (no arguments, environment values or prompts).

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/miteshpant/rewrap/pkg/agentwatch"
)

func init() { register("agents", cmdAgents) }

func cmdAgents(e *env, args []string) error {
	fs := newFlags(e, "agents")
	var homes multiFlag
	fs.Var(&homes, "home", "a home folder to read, as USER=PATH or PATH (repeatable; default: yours, or every user's when run as an administrator)")
	var with multiFlag
	fs.Var(&with, "with", "a Rewrap scan result (JSON) of this machine: the keys it found count as secrets agents may reach (repeatable)")
	people := fs.String("people", "", "a people file: CSV with user,email[,name] columns, or JSON, mapping OS accounts to people")
	planFile := fs.String("config", "", "a planning file (plan.json): its systems' host: and folder patterns give each agent a system and an owner")
	policyFile := fs.String("policy", "", "a policy file (JSON; default: the built-in baseline)")
	failOn := fs.String("fail-on", "", "exit with code 3 if any violation is at or above this severity: low, medium, high or critical (for CI)")
	logs := fs.Bool("logs", false, "also read the agents' own session logs (Claude Code, Codex) for keys and credential files they touched; keeps tool, path and time only")
	logsSince := fs.String("logs-since", "30d", "how far back to read logs: days (30d) or a duration (12h)")
	format := fs.String("format", "text", "text or json")
	out := fs.String("o", "", "output file (default stdout)")
	noProcs := fs.Bool("no-processes", false, "do not read the process list (installed agents only)")
	noSweep := fs.Bool("no-sweep", false, "do not look through the home folders for MCP configurations outside the known agents' folders")
	list := fs.Bool("families", false, "list the agent families it recognizes and exit")
	familiesFile := fs.String("families-file", "", "a JSON file of custom agent families to recognize too (docs/agentwatch.md)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	var custom []agentwatch.Family
	if *familiesFile != "" {
		fs, err := agentwatch.LoadFamilies(*familiesFile)
		if err != nil {
			return exitError{exitUsage, err.Error()}
		}
		custom = fs
	}
	if *list {
		tw := tabwriter.NewWriter(e.stdout, 2, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tAGENT\tVENDOR\t")
		for _, f := range append(append([]agentwatch.Family(nil), agentwatch.Families...), custom...) {
			fmt.Fprintf(tw, "%s\t%s\t%s\t\n", f.ID, f.Name, f.Vendor)
		}
		return tw.Flush()
	}
	o := agentwatch.Options{NoProcesses: *noProcs, NoSweep: *noSweep, Families: custom}
	for _, h := range homes {
		usr, path, ok := strings.Cut(h, "=")
		if !ok {
			path, usr = h, filepath.Base(filepath.Clean(h))
		}
		o.Homes = append(o.Homes, agentwatch.Home{User: usr, Path: path})
	}
	host, _ := os.Hostname()
	for _, p := range with {
		s, err := agentwatch.LoadScan(p, host)
		if err != nil {
			return exitError{exitUsage, err.Error()}
		}
		o.Secrets = append(o.Secrets, s...)
	}
	if *people != "" {
		ps, err := agentwatch.LoadPeople(*people)
		if err != nil {
			return exitError{exitUsage, err.Error()}
		}
		o.People = ps
	}
	if *planFile != "" {
		ss, err := agentwatch.LoadPlan(*planFile)
		if err != nil {
			return exitError{exitUsage, err.Error()}
		}
		o.Systems = ss
	}
	if *failOn != "" && !slices.Contains(agentwatch.Severities, *failOn) {
		return exitError{exitUsage, "--fail-on must be low, medium, high or critical"}
	}
	if *policyFile != "" {
		p, err := agentwatch.LoadPolicy(*policyFile)
		if err != nil {
			return exitError{exitUsage, err.Error()}
		}
		o.Policy = &p
	}
	if *logs {
		d, err := parseAge(*logsSince)
		if err != nil {
			return exitError{exitUsage, "--logs-since: " + err.Error()}
		}
		o.Logs, o.LogsSince = true, time.Now().Add(-d)
	}
	rep, err := agentwatch.Scan(o)
	if err != nil {
		return err
	}
	var w io.Writer = e.stdout
	if *out != "" {
		// The report names keys, credential files and who can read them:
		// only its owner may read it, also when the file already existed.
		f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		f.Chmod(0o600)
		w = f
	}
	switch *format {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			return err
		}
	case "text":
		// Names come from files anyone can write (a cloned repository's
		// .mcp.json): no control characters reach the terminal.
		writeAgents(termSafe{w}, rep)
	default:
		return exitError{exitUsage, "unknown format " + *format + " (text or json)"}
	}
	if *failOn != "" {
		for _, v := range allViolations(rep) {
			if agentwatch.SeverityAtLeast(v.Severity, *failOn) {
				return exitError{exitGate, fmt.Sprintf("policy violations at or above %q (exit %d)", *failOn, exitGate)}
			}
		}
	}
	return nil
}

// allViolations are the violations of the agents, of the MCP
// configurations found outside their folders, and of the possible agents
// agentwatch does not recognize.
func allViolations(r *agentwatch.Report) []agentwatch.Violation {
	var out []agentwatch.Violation
	for _, a := range r.Agents {
		out = append(out, a.Violations...)
	}
	for _, c := range r.MCPConfigs {
		out = append(out, c.Violations...)
	}
	for _, u := range r.Unknown {
		out = append(out, u.Violations...)
	}
	return out
}

func writeAgents(w io.Writer, r *agentwatch.Report) {
	running := 0
	mcp := 0
	for _, a := range r.Agents {
		if a.Running {
			running++
		}
		mcp += len(a.MCPServers)
	}
	reaching, creds, violations := 0, 0, len(allViolations(r))
	for _, a := range r.Agents {
		if len(a.Reach) > 0 {
			reaching++
		}
		creds += len(a.Credentials)
	}
	for _, c := range r.MCPConfigs {
		creds += len(c.Credentials)
	}
	fmt.Fprintf(w, "AI agents on %s: %d found (%d running), %d MCP servers. Read: %s.\n", r.Host, len(r.Agents), running, mcp, strings.Join(r.Homes, ", "))
	fmt.Fprintf(w, "Policy %s: %s.\n", r.Policy, plural(violations, "violation"))
	if r.LogsSince != nil {
		ev := 0
		for _, a := range r.Agents {
			ev += len(a.Evidence)
		}
		fmt.Fprintf(w, "Logs: read since %s; %s of an agent touching a key or credential file.\n", r.LogsSince.Format("2006-01-02"), plural(ev, "record"))
	}
	fmt.Fprintf(w, "Secrets: %d checked; %s can reach at least one; %s written in plain text in agent configs.\n", r.Secrets, plural(reaching, "agent"), plural(creds, "credential"))
	for _, n := range r.Notes {
		fmt.Fprintf(w, "Note: %s\n", n)
	}
	defer writeUnknown(w, r)
	defer writeMCPConfigs(w, r)
	if len(r.Agents) == 0 {
		return
	}
	tw := tabwriter.NewWriter(w, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "\nAGENT\tUSER\tOWNER\tSTATE\tVERSION\tAPPROVAL\tSHELL\tSANDBOX\tMCP SERVERS\t")
	for _, a := range r.Agents {
		state := "installed"
		switch {
		case a.Running && a.Installed:
			state = "running"
		case a.Running:
			state = "running (no config)"
		}
		c := a.Capabilities
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\t\n", a.Name, a.User, ownerText(a.Owner), state, orDash(a.Version), c.Approval, c.Shell, c.Sandbox, len(a.MCPServers))
	}
	tw.Flush()
	for _, a := range r.Agents {
		c := a.Capabilities
		if len(a.MCPServers) == 0 && len(a.Notes) == 0 && !c.Bypass() && len(c.ExtraDirs)+len(c.DenyRead)+len(c.Commands)+len(c.Hooks)+len(a.Reach)+len(a.Credentials)+len(a.Violations)+len(a.Evidence) == 0 {
			continue
		}
		fmt.Fprintf(w, "\n%s (%s):\n", a.Name, a.User)
		for _, v := range a.Violations {
			fmt.Fprintf(w, "  [%s] %s (%s)\n", strings.ToUpper(v.Severity), v.Message, v.Rule)
		}
		if c.Bypass() {
			fmt.Fprintln(w, "  Acts without asking and without a sandbox (bypass)")
		}
		if len(c.ExtraDirs) > 0 {
			fmt.Fprintf(w, "  Extra folders: %s\n", strings.Join(c.ExtraDirs, ", "))
		}
		if len(c.DenyRead) > 0 {
			fmt.Fprintf(w, "  Told not to read: %s\n", strings.Join(c.DenyRead, ", "))
		}
		if len(c.Commands) > 0 {
			fmt.Fprintf(w, "  Runs without asking: %s\n", strings.Join(c.Commands, ", "))
		}
		if len(c.Hooks) > 0 {
			fmt.Fprintf(w, "  Hooks it runs by itself: %s\n", strings.Join(c.Hooks, ", "))
		}
		for _, s := range a.MCPServers {
			target := s.Command
			if s.Transport != "stdio" {
				target = s.Host
			}
			where := ""
			if s.Scope != "" {
				where = " in " + s.Scope
			}
			env := ""
			if len(s.EnvKeys) > 0 {
				env = ", env: " + strings.Join(s.EnvKeys, " ")
			}
			fmt.Fprintf(w, "  MCP %s%s: %s %s%s\n", s.Name, where, s.Transport, orDash(target), env)
		}
		for _, x := range a.Reach {
			enc := ""
			if x.Unencrypted {
				enc = ", unencrypted"
			}
			why := ""
			if x.Why != "" {
				why = "; " + x.Why
			}
			fmt.Fprintf(w, "  Can read %s (%s%s, via %s%s)\n", x.Path, x.Kind, enc, x.Via, why)
		}
		type touched struct {
			kind, tools string
			n           int
			last        time.Time
		}
		seen := map[string]*touched{}
		var order []string
		for _, e := range a.Evidence {
			t := seen[e.Path]
			if t == nil {
				t = &touched{kind: e.Kind}
				seen[e.Path] = t
				order = append(order, e.Path)
			}
			t.n++
			if !strings.Contains(" "+t.tools+",", " "+e.Tool+",") {
				t.tools = strings.TrimPrefix(t.tools+", "+e.Tool, ", ")
			}
			if e.Time.After(t.last) {
				t.last = e.Time
			}
		}
		for _, p := range order {
			t := seen[p]
			fmt.Fprintf(w, "  Touched %s (%s): %s with %s, last %s\n", p, t.kind, plural(t.n, "time"), t.tools, t.last.Format("2006-01-02 15:04 MST"))
		}
		for _, x := range a.Credentials {
			where := x.Config
			if x.Server != "" {
				where += ", MCP " + x.Server
			}
			fmt.Fprintf(w, "  Plain-text credential %s in %s (value not shown)\n", x.Key, where)
		}
		for _, n := range a.Notes {
			fmt.Fprintf(w, "  Note: %s\n", n)
		}
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func ownerText(o agentwatch.Owner) string {
	parts := []string{}
	if o.Person != "" {
		parts = append(parts, o.Person)
	}
	if o.System != "" {
		sys := o.SystemName
		if sys == "" {
			sys = o.System
		}
		parts = append(parts, sys)
	}
	if !o.Known {
		return strings.Join(append(parts, "unowned"), ", ")
	}
	return strings.Join(parts, ", ")
}

// parseAge reads "30d" or a Go duration ("12h").
func parseAge(s string) (time.Duration, error) {
	if d, ok := strings.CutSuffix(s, "d"); ok {
		var n int
		if _, err := fmt.Sscanf(d, "%d", &n); err != nil || n <= 0 || fmt.Sprint(n) != d {
			return 0, fmt.Errorf("%q is not a number of days", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%q is not 30d or a duration like 12h", s)
	}
	return d, nil
}

// writeMCPConfigs lists MCP configurations found outside the known agents'
// folders.
func writeMCPConfigs(w io.Writer, r *agentwatch.Report) {
	if len(r.MCPConfigs) == 0 {
		return
	}
	fmt.Fprintf(w, "\nMCP configurations outside the known agents' folders (%d):\n", len(r.MCPConfigs))
	for _, c := range r.MCPConfigs {
		fmt.Fprintf(w, "  %s (%s)\n", c.Path, c.User)
		for _, v := range c.Violations {
			fmt.Fprintf(w, "    [%s] %s (%s)\n", strings.ToUpper(v.Severity), v.Message, v.Rule)
		}
		for _, s := range c.Servers {
			target := s.Command
			if s.Transport != "stdio" {
				target = s.Host
			}
			fmt.Fprintf(w, "    MCP %s: %s %s\n", s.Name, s.Transport, orDash(target))
		}
	}
}

// writeUnknown lists processes that look like AI agents agentwatch does not
// recognize, and AI keys exported in a user's shell.
func writeUnknown(w io.Writer, r *agentwatch.Report) {
	if len(r.Unknown) > 0 {
		fmt.Fprintf(w, "\nPossible AI agents it does not recognize (%d): describe them in a families file, or ignore them in the policy\n", len(r.Unknown))
		for _, u := range r.Unknown {
			fmt.Fprintf(w, "  %s (pid %d, account %s): %s\n", u.Exe, u.PID, u.User, strings.Join(u.Signals, ", "))
		}
	}
	for _, k := range r.AmbientKeys {
		fmt.Fprintf(w, "\nNote: %s is in the environment of %d of %s's programs (exported in the shell?): every program and agent they start can read it\n", k.Name, k.Processes, k.User)
	}
}

// termSafe drops control characters (escape sequences, carriage returns,
// bells) and bidirectional overrides from text bound for a terminal,
// keeping newlines and tabs.
type termSafe struct{ w io.Writer }

func (t termSafe) Write(p []byte) (int, error) {
	out := strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return r
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f), r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069:
			return '?'
		}
		return r
	}, string(p))
	if _, err := io.WriteString(t.w, out); err != nil {
		return 0, err
	}
	return len(p), nil
}
