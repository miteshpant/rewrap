// SPDX-License-Identifier: FSL-1.1-ALv2

// Package tickets turns a migration plan into work in the trackers teams
// already use (Jira, ServiceNow): one ticket per application with findings at
// risk, assigned through the application's owner and team, updated only when
// its findings change, and closed when a rescan shows them fixed.
//
// Every ticket carries a stable key (rewrap:<system id>) in a field the
// tracker can search (a Jira label, a ServiceNow correlation_id), so a sync
// never opens a second ticket for the same work, even with no local state.
package tickets

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/plan"
)

// Ticket is what a tracker knows about one Rewrap ticket.
type Ticket struct {
	ID     string // tracker id: Jira key, ServiceNow sys_id
	Ref    string // what people see: PROJ-12, INC0010023
	URL    string
	Open   bool
	Digest string // the findings digest the ticket was last written with, if the tracker keeps it
}

// Content is a ticket's text.
type Content struct {
	Key      string // rewrap:<system id>
	Summary  string
	Body     string // plain text with simple structure; trackers render it
	Owner    string
	Team     string
	Priority int    // 1 (highest) to 4
	Digest   string // identifies the findings described
}

// Tracker is a ticket system.
type Tracker interface {
	Name() string
	// Find returns the newest ticket with this key, or nil.
	Find(ctx context.Context, key string) (*Ticket, error)
	Create(ctx context.Context, c Content) (*Ticket, error)
	// Update rewrites an open ticket and adds a note saying what changed.
	Update(ctx context.Context, t *Ticket, c Content, note string) error
	// Close resolves a ticket with a note.
	Close(ctx context.Context, t *Ticket, note string) error
}

// Action is one change a sync makes (or would make, in a dry run).
type Action struct {
	Kind    string `json:"kind"` // create, update, close, reopen, unchanged, skip
	Key     string `json:"key"`
	System  string `json:"system"`
	Ticket  string `json:"ticket,omitempty"`
	URL     string `json:"url,omitempty"`
	Reason  string `json:"reason"`
	Error   string `json:"error,omitempty"`
	Summary string `json:"summary,omitempty"`
}

// Options control a sync.
type Options struct {
	DryRun     bool
	MaxNew     int    // most tickets to open in one sync (default 25): a misconfigured plan cannot flood a queue
	Unassigned bool   // also open tickets for places no application claims (one per host or bucket)
	ReportURL  string // link to the Rewrap plan, if the server is reachable by ticket readers
	MaxListed  int    // findings listed per ticket (default 25)
	Now        time.Time
}

// Group is the work for one ticket.
type Group struct {
	Key      string
	System   plan.System
	Items    []plan.Item // at risk, not excepted
	Evidence bool        // the system's places were scanned (so "no findings" means fixed)
	// Names maps system IDs to names, for findings shared with others.
	Names map[string]string
}

// Groups collects a plan's findings at risk into ticket groups: one per
// system, and with unassigned, one per unowned place.
func Groups(p *plan.Plan, unassigned bool) []Group {
	bySys := map[string]*Group{}
	var order []string
	names := map[string]string{}
	for _, st := range p.Systems {
		names[st.System.ID] = st.System.Name
	}
	for _, st := range p.Systems {
		g := &Group{Key: "rewrap:" + st.System.ID, System: st.System, Evidence: !st.NoEvidence, Names: names}
		bySys[st.System.ID] = g
		order = append(order, st.System.ID)
	}
	gaps := map[string]*Group{}
	var gapOrder []string
	for _, it := range p.Items {
		if it.Exception != "" || (it.Finding.Risk == algo.RiskNone && !it.Finding.QuantumVulnerable) {
			continue
		}
		if it.System != "" {
			if g := bySys[it.System]; g != nil {
				g.Items = append(g.Items, it)
			}
			// A shared place is on every claiming application's ticket, so
			// none is closed while it is still at risk.
			for _, o := range it.SharedWith {
				if g := bySys[o]; g != nil {
					g.Items = append(g.Items, it)
				}
			}
			continue
		}
		if !unassigned {
			continue
		}
		where := gapOf(p, it)
		if gaps[where] == nil {
			gaps[where] = &Group{Key: "rewrap:unowned:" + where, System: plan.System{ID: "unowned:" + where, Name: "Unowned: " + where}, Evidence: true}
			gapOrder = append(gapOrder, where)
		}
		gaps[where].Items = append(gaps[where].Items, it)
	}
	var out []Group
	for _, id := range order {
		out = append(out, *bySys[id])
	}
	sort.Strings(gapOrder)
	for _, w := range gapOrder {
		out = append(out, *gaps[w])
	}
	return out
}

// gapOf names the unowned place of an item as the plan's gap list does.
func gapOf(p *plan.Plan, it plan.Item) string {
	for _, g := range p.Unowned {
		if g.Example == it.Finding.Location {
			return g.Where
		}
	}
	loc := it.Finding.Location
	if i := strings.Index(loc, "://"); i >= 0 {
		rest := loc[i+3:]
		if j := strings.IndexAny(rest, "/:"); j >= 0 {
			rest = rest[:j]
		}
		if k := strings.LastIndex(rest, "@"); k >= 0 {
			rest = rest[k+1:]
		}
		return strings.ToLower(rest)
	}
	return "local"
}

// Digest identifies a group's findings, so unchanged tickets are left alone.
func Digest(items []plan.Item) string {
	keys := make([]string, 0, len(items))
	for _, it := range items {
		keys = append(keys, it.Finding.Location+"\x00"+it.Finding.Risk.String())
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		h.Write([]byte(k + "\n"))
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// Render writes a group's ticket.
func Render(g Group, o Options) Content {
	maxListed := o.MaxListed
	if maxListed <= 0 {
		maxListed = 25
	}
	items := append([]plan.Item(nil), g.Items...)
	sort.SliceStable(items, func(i, j int) bool { return items[i].Priority.Score > items[j].Priority.Score })
	counts := map[algo.Risk]int{}
	for _, it := range items {
		counts[it.Finding.Risk]++
	}
	prio := 4
	switch {
	case counts[algo.RiskCritical] > 0:
		prio = 1
	case counts[algo.RiskHigh] > 0:
		prio = 2
	case counts[algo.RiskMedium] > 0:
		prio = 3
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Rewrap found %d place(s) in %s protected by cryptography that is broken today or that a quantum computer will break", len(items), g.System.Name)
	if n := counts[algo.RiskCritical]; n > 0 {
		fmt.Fprintf(&b, " (%d critical)", n)
	}
	b.WriteString(".\n\n")
	if g.System.Owner != "" {
		fmt.Fprintf(&b, "Owner: %s\n", g.System.Owner)
	}
	if g.System.Team != "" {
		fmt.Fprintf(&b, "Team: %s\n", g.System.Team)
	}
	if g.System.TargetDate != "" {
		fmt.Fprintf(&b, "Target date: %s\n", g.System.TargetDate)
	}
	var own, shared []plan.Item
	for _, it := range items {
		if it.System == "" || it.System == g.System.ID {
			own = append(own, it)
		} else {
			shared = append(shared, it)
		}
	}
	name := func(id string) string {
		if n := g.Names[id]; n != "" {
			return n
		}
		return id
	}
	line := func(it plan.Item) {
		f := it.Finding
		var algs []string
		for _, a := range f.Algorithms {
			algs = append(algs, a.Name)
		}
		fmt.Fprintf(&b, "- [%s] %s (%s)", f.Risk, f.Location, strings.Join(algs, ", "))
		if f.Advice != "" {
			fmt.Fprintf(&b, ": %s", f.Advice)
		}
		if len(it.SharedWith) > 0 && it.System == g.System.ID {
			var others []string
			for _, o := range it.SharedWith {
				others = append(others, name(o))
			}
			fmt.Fprintf(&b, " [shared with %s]", strings.Join(others, ", "))
		}
		b.WriteString("\n")
	}
	listed := 0
	if len(own) > 0 {
		b.WriteString("\nWhat to fix, highest priority first:\n")
		for _, it := range own {
			if listed == maxListed {
				fmt.Fprintf(&b, "- … and %d more (see the full plan)\n", len(own)-listed)
				break
			}
			line(it)
			listed++
		}
	}
	if len(shared) > 0 {
		b.WriteString("\nShared with other applications. Their accountable owner fixes these; this ticket closes once a rescan shows them fixed:\n")
		for i, it := range shared {
			if i == maxListed {
				fmt.Fprintf(&b, "- … and %d more (see the full plan)\n", len(shared)-i)
				break
			}
			f := it.Finding
			fmt.Fprintf(&b, "- [%s] %s: fixed by %s", f.Risk, f.Location, name(it.System))
			if it.Owner != "" {
				fmt.Fprintf(&b, " (owner %s)", it.Owner)
			}
			b.WriteString("\n")
		}
	}
	if o.ReportURL != "" {
		fmt.Fprintf(&b, "\nFull plan: %s\n", o.ReportURL)
	}
	fmt.Fprintf(&b, "\nThis ticket is managed by Rewrap (%s). It is updated when the findings change and resolved automatically when a rescan shows them fixed.\n", g.Key)
	sum := fmt.Sprintf("Quantum-vulnerable cryptography in %s: %d finding(s)", g.System.Name, len(items))
	if len(shared) > 0 {
		sum += fmt.Sprintf(" (%d shared)", len(shared))
	}
	if n := counts[algo.RiskCritical]; n > 0 {
		sum += fmt.Sprintf(", %d critical", n)
	}
	return Content{Key: g.Key, Summary: sum, Body: b.String(), Owner: g.System.Owner, Team: g.System.Team, Priority: prio, Digest: Digest(items)}
}

// State remembers what each ticket was last written with, so a sync does
// not touch tickets whose findings are unchanged. It is a cache: losing it
// costs one round of updates, never a duplicate.
type State map[string]StateEntry

// StateEntry is the last known state of one ticket.
type StateEntry struct {
	Ticket string    `json:"ticket"`
	Digest string    `json:"digest"`
	Synced time.Time `json:"synced"`
}

// Sync brings the tracker in line with the plan and returns what it did.
func Sync(ctx context.Context, tr Tracker, p *plan.Plan, st State, o Options) ([]Action, error) {
	if o.MaxNew <= 0 {
		o.MaxNew = 25
	}
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	var actions []Action
	created := 0
	groups := Groups(p, o.Unassigned)
	current := map[string]bool{}
	for _, g := range groups {
		current[g.Key] = true
	}
	for _, g := range groups {
		a := Action{Key: g.Key, System: g.System.Name}
		c := Render(g, o)
		a.Summary = c.Summary
		t, err := tr.Find(ctx, g.Key)
		if err != nil {
			return actions, fmt.Errorf("%s: finding %s: %w", tr.Name(), g.Key, err)
		}
		if t != nil {
			a.Ticket, a.URL = t.Ref, t.URL
		}
		last := st[g.Key]
		switch {
		case len(g.Items) == 0 && (t == nil || !t.Open):
			continue // nothing to do, nothing open
		case len(g.Items) == 0 && !g.Evidence:
			a.Kind, a.Reason = "unchanged", "no scan covers this application yet, so the ticket stays open"
		case len(g.Items) == 0:
			a.Kind, a.Reason = "close", "the latest scans show no findings at risk"
			if !o.DryRun {
				err = tr.Close(ctx, t, fmt.Sprintf("Rewrap: resolved automatically. The latest scans (%s) show no findings at risk in %s.", o.Now.UTC().Format("2006-01-02 15:04 UTC"), g.System.Name))
			}
		case t == nil || !t.Open:
			if created >= o.MaxNew {
				a.Kind, a.Reason = "skip", fmt.Sprintf("more than %d new tickets in one sync; the rest open next time", o.MaxNew)
				break
			}
			created++
			a.Kind, a.Reason = "create", fmt.Sprintf("%d finding(s) at risk", len(g.Items))
			if t != nil {
				a.Kind, a.Reason = "reopen", fmt.Sprintf("%s was closed, but %d finding(s) are still at risk", t.Ref, len(g.Items))
				c.Body = fmt.Sprintf("Follows %s, which was closed while findings remained.\n\n", t.Ref) + c.Body
			}
			if !o.DryRun {
				var nt *Ticket
				if nt, err = tr.Create(ctx, c); err == nil {
					a.Ticket, a.URL = nt.Ref, nt.URL
					st[g.Key] = StateEntry{Ticket: nt.Ref, Digest: c.Digest, Synced: o.Now}
				}
			}
		case last.Digest == c.Digest && last.Ticket == t.Ref, t.Digest != "" && t.Digest == c.Digest:
			a.Kind, a.Reason = "unchanged", "same findings as last time"
			continue
		default:
			a.Kind, a.Reason = "update", fmt.Sprintf("findings changed: now %d at risk", len(g.Items))
			if !o.DryRun {
				if err = tr.Update(ctx, t, c, fmt.Sprintf("Rewrap: findings changed (%s): %d at risk now.", o.Now.UTC().Format("2006-01-02"), len(g.Items))); err == nil {
					st[g.Key] = StateEntry{Ticket: t.Ref, Digest: c.Digest, Synced: o.Now}
				}
			}
		}
		if err != nil {
			a.Error = err.Error()
		}
		if a.Kind == "close" && err == nil && !o.DryRun {
			delete(st, g.Key)
		}
		actions = append(actions, a)
	}
	// Tickets this sync opened before whose place no longer appears: an
	// unowned place fixed (or now claimed by an application), or an
	// application removed from the plan. Close them, saying why.
	var orphans []string
	for key := range st {
		if !current[key] {
			orphans = append(orphans, key)
		}
	}
	sort.Strings(orphans)
	for _, key := range orphans {
		t, err := tr.Find(ctx, key)
		if err != nil {
			return actions, fmt.Errorf("%s: finding %s: %w", tr.Name(), key, err)
		}
		if t == nil || !t.Open {
			if !o.DryRun {
				delete(st, key)
			}
			continue
		}
		name := strings.TrimPrefix(key, "rewrap:")
		if w, ok := strings.CutPrefix(name, "unowned:"); ok {
			name = "Unowned: " + w
		}
		a := Action{Kind: "close", Key: key, System: name, Ticket: t.Ref, URL: t.URL,
			Reason: "no longer at risk, or now part of an application with its own ticket"}
		if !o.DryRun {
			if err := tr.Close(ctx, t, fmt.Sprintf("Rewrap: resolved automatically. As of %s no findings at risk remain for %s, or they now belong to an application with its own ticket.", o.Now.UTC().Format("2006-01-02 15:04 UTC"), name)); err != nil {
				a.Error = err.Error()
			} else {
				delete(st, key)
			}
		}
		actions = append(actions, a)
	}
	return actions, nil
}
