//go:build !rewrap_scanner && !rewrap_remediator && !rewrap_finder && !rewrap_agentwatch

// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/miteshpant/rewrap/pkg/plan"
	"github.com/miteshpant/rewrap/pkg/tickets"
)

// checkTrackerURL refuses to send tracker credentials in the clear: the
// address must be https, except on this machine (a local test tracker).
func checkTrackerURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("tracker address %q: give the full address, e.g. https://acme.atlassian.net", raw)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		h := u.Hostname()
		if ip := net.ParseIP(h); h == "localhost" || (ip != nil && ip.IsLoopback()) {
			return nil
		}
	}
	return fmt.Errorf("tracker address %q: use https, so the credentials are not sent in the clear (http is accepted only for localhost)", raw)
}

// cmdTickets opens, updates and closes Jira or ServiceNow tickets from a
// migration plan. Without --apply it only shows what it would do.
func cmdTickets(e *env, args []string) error {
	if len(args) == 0 || args[0] != "sync" {
		return exitError{exitUsage, "usage: rewrap tickets sync --plan plan.json --jira URL --project KEY | --servicenow URL [--apply] <scan.json>..."}
	}
	fs := newFlags(e, "tickets sync")
	planPath := fs.String("plan", "plan.json", "planning file with applications and owners (rewrap owners import)")
	jira := fs.String("jira", "", "Jira Cloud site, e.g. https://acme.atlassian.net (credentials: REWRAP_JIRA_EMAIL, REWRAP_JIRA_TOKEN)")
	project := fs.String("project", "", "Jira project key")
	issueType := fs.String("issue-type", "Task", "Jira issue type")
	snow := fs.String("servicenow", "", "ServiceNow instance, e.g. https://acme.service-now.com (credentials: REWRAP_SERVICENOW_TOKEN, or REWRAP_SERVICENOW_USER and REWRAP_SERVICENOW_PASSWORD)")
	table := fs.String("table", "incident", "ServiceNow table")
	group := fs.String("default-group", "", "ServiceNow assignment group for tickets whose application names no team")
	statePath := fs.String("state", "rewrap-tickets.json", "file remembering what each ticket was last written with")
	apply := fs.Bool("apply", false, "make the changes (default: only show them)")
	unassigned := fs.Bool("unassigned", false, "also open tickets for places no application claims, one per host or bucket")
	maxNew := fs.Int("max-new", 25, "most tickets to open in one run")
	reportURL := fs.String("report-url", "", "link to the full plan, added to each ticket")
	pos, err := parse(fs, args[1:])
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return exitError{exitUsage, "tickets sync needs one or more saved scans"}
	}
	for _, u := range []string{*jira, *snow} {
		if u == "" {
			continue
		}
		if err := checkTrackerURL(u); err != nil {
			return exitError{exitUsage, err.Error()}
		}
	}
	var tr tickets.Tracker
	switch {
	case *jira != "" && *snow != "":
		return exitError{exitUsage, "choose --jira or --servicenow"}
	case *jira != "":
		if *project == "" {
			return exitError{exitUsage, "--jira needs --project"}
		}
		j := &tickets.Jira{BaseURL: *jira, Email: os.Getenv("REWRAP_JIRA_EMAIL"), Token: os.Getenv("REWRAP_JIRA_TOKEN"), Project: *project, IssueType: *issueType}
		if j.Email == "" || j.Token == "" {
			return errors.New("set REWRAP_JIRA_EMAIL and REWRAP_JIRA_TOKEN (an API token from id.atlassian.com)")
		}
		tr = j
	case *snow != "":
		s := &tickets.ServiceNow{BaseURL: *snow, Token: os.Getenv("REWRAP_SERVICENOW_TOKEN"), User: os.Getenv("REWRAP_SERVICENOW_USER"), Password: os.Getenv("REWRAP_SERVICENOW_PASSWORD"), Table: *table}
		if s.Token == "" && (s.User == "" || s.Password == "") {
			return errors.New("set REWRAP_SERVICENOW_TOKEN, or REWRAP_SERVICENOW_USER and REWRAP_SERVICENOW_PASSWORD")
		}
		if *group != "" {
			s.Fields = map[string]string{"assignment_group": *group}
		}
		tr = s
	default:
		return exitError{exitUsage, "name a tracker: --jira URL --project KEY, or --servicenow URL"}
	}
	pb, err := os.ReadFile(*planPath)
	if err != nil {
		return err
	}
	cfg, err := loadPlanFile(e, *planPath, pb)
	if err != nil {
		return err
	}
	results, err := readPlanScans(e, pos)
	if err != nil {
		return err
	}
	st := tickets.State{}
	if b, err := os.ReadFile(*statePath); err == nil {
		if err := json.Unmarshal(b, &st); err != nil {
			return fmt.Errorf("%s: %w", *statePath, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	p := plan.Build(results, cfg.Systems, cfg.Exceptions, time.Now(), cfg.Vendors...)
	actions, err := tickets.Sync(e.ctx, tr, p, st, tickets.Options{DryRun: !*apply, MaxNew: *maxNew, Unassigned: *unassigned, ReportURL: *reportURL})
	var stateErr error
	if *apply {
		if b, merr := json.MarshalIndent(st, "", "  "); merr != nil {
			stateErr = merr
		} else if werr := os.WriteFile(*statePath, append(b, '\n'), 0o644); werr != nil {
			stateErr = fmt.Errorf("the tickets were changed, but %s could not be written (the next run finds them again by their key): %w", *statePath, werr)
		}
	}
	tw := tabwriter.NewWriter(e.stdout, 0, 2, 2, ' ', 0)
	failed := 0
	for _, a := range actions {
		ref := a.Ticket
		if ref == "" {
			ref = "-"
		}
		note := a.Reason
		if a.Error != "" {
			note, failed = "FAILED: "+a.Error, failed+1
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", a.Kind, a.System, ref, note)
	}
	tw.Flush()
	if len(actions) == 0 {
		fmt.Fprintln(e.stdout, "Nothing to change: every ticket matches the latest scans.")
	}
	if err != nil {
		return err
	}
	if stateErr != nil {
		return stateErr
	}
	if !*apply && len(actions) > 0 {
		fmt.Fprintf(e.stdout, "\nNothing was changed in %s. Run again with --apply to make these changes.\n", tr.Name())
	}
	if *apply && len(actions) > 0 {
		// TR-16: a closing line, as the dry run has.
		done := map[string]int{}
		for _, a := range actions {
			if a.Error == "" {
				done[a.Kind]++
			}
		}
		var parts []string
		for _, k := range []struct{ kind, past string }{{"create", "created"}, {"update", "updated"}, {"close", "closed"}, {"reopen", "reopened"}, {"skip", "left for the next sync"}, {"unchanged", "unchanged"}} {
			if n := done[k.kind]; n > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", n, k.past))
			}
		}
		if failed > 0 {
			parts = append(parts, fmt.Sprintf("%d failed", failed))
		}
		fmt.Fprintf(e.stdout, "\n%s: %s.\n", tr.Name(), strings.Join(parts, ", "))
	}
	if failed > 0 {
		return fmt.Errorf("%d ticket(s) could not be written", failed)
	}
	return nil
}
