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
	"strings"
	"text/tabwriter"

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
	format := fs.String("format", "text", "text or json")
	out := fs.String("o", "", "output file (default stdout)")
	noProcs := fs.Bool("no-processes", false, "do not read the process list (installed agents only)")
	list := fs.Bool("families", false, "list the agent families it recognizes and exit")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *list {
		tw := tabwriter.NewWriter(e.stdout, 2, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tAGENT\tVENDOR\t")
		for _, f := range agentwatch.Families {
			fmt.Fprintf(tw, "%s\t%s\t%s\t\n", f.ID, f.Name, f.Vendor)
		}
		return tw.Flush()
	}
	o := agentwatch.Options{NoProcesses: *noProcs}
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
	rep, err := agentwatch.Scan(o)
	if err != nil {
		return err
	}
	var w io.Writer = e.stdout
	if *out != "" {
		f, err := os.Create(*out)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	switch *format {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	case "text":
		writeAgents(w, rep)
		return nil
	}
	return exitError{exitUsage, "unknown format " + *format + " (text or json)"}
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
	reaching, creds := 0, 0
	for _, a := range r.Agents {
		if len(a.Reach) > 0 {
			reaching++
		}
		creds += len(a.Credentials)
	}
	fmt.Fprintf(w, "AI agents on %s: %d found (%d running), %d MCP servers. Read: %s.\n", r.Host, len(r.Agents), running, mcp, strings.Join(r.Homes, ", "))
	fmt.Fprintf(w, "Secrets: %d checked; %s can reach at least one; %s written in plain text in agent configs.\n", r.Secrets, plural(reaching, "agent"), plural(creds, "credential"))
	for _, n := range r.Notes {
		fmt.Fprintf(w, "Note: %s\n", n)
	}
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
		if len(a.MCPServers) == 0 && len(a.Notes) == 0 && !c.Bypass() && len(c.ExtraDirs)+len(c.DenyRead)+len(c.Commands)+len(a.Reach)+len(a.Credentials) == 0 {
			continue
		}
		fmt.Fprintf(w, "\n%s (%s):\n", a.Name, a.User)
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
			fmt.Fprintf(w, "  Can read %s (%s%s, via %s)\n", x.Path, x.Kind, enc, x.Via)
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
