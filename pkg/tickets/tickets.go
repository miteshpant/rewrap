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
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"sort"
	"strconv"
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
	// Kept marks a ticket left as it was, returned only with
	// Options.KeepUnchanged: not a change.
	Kept bool `json:"-"`
}

// Options control a sync.
type Options struct {
	DryRun bool
	// TrafficUnknown is set when traffic data could not be read this time
	// (or there is none): a ticket opened for traffic below target then
	// stays as it is instead of closing as fixed (review HR-11).
	TrafficUnknown bool
	MaxNew         int    // most tickets to open in one sync (default 25): a misconfigured plan cannot flood a queue
	Unassigned     bool   // also open tickets for places no application claims (one per host or bucket)
	ReportURL      string // link to the Rewrap plan, if the server is reachable by ticket readers
	// PlaceRescanned reports whether an unowned place (host:NAME,
	// bucket:NAME or a folder) was covered by complete scans: a ticket
	// for an unowned place that no longer appears is closed only then.
	// Sync sets it from the plan; nil means no evidence, so such tickets
	// stay open.
	PlaceRescanned func(place string) bool
	MaxListed      int // findings listed per ticket (default 25)
	Now            time.Time
	// KeepUnchanged also returns tickets left as they were ("unchanged"),
	// so a page can list every ticket Rewrap manages, not only this
	// sync's changes. The command line leaves it off and prints changes.
	KeepUnchanged bool
}

// Group is the work for one ticket. It holds what the ticket shows, not
// every finding: the highest-priority findings up to the listing limit,
// counts, and a digest of all of them, so ticket sync over millions of
// findings needs memory for the tickets only.
type Group struct {
	Key      string
	System   plan.System
	Evidence bool // the system's places were scanned (so "no findings" means fixed)
	// Unscanned counts the system's places no complete scan covered (and
	// UnscannedList names the first): while any remain, the ticket is
	// not closed, since what was not looked at is not fixed.
	Unscanned     int
	UnscannedList []string
	// Names maps system IDs to names, for findings shared with others.
	Names map[string]string

	// Traffic is what traffic logs say about the application's services,
	// when any were seen: shown on the ticket, not part of its digest, so
	// changing traffic alone does not update the ticket.
	Traffic *plan.AppTraffic

	Own, Shared           []plan.Item // highest priority first, at most the listing limit
	OwnCount, SharedCount int
	Counts                map[algo.Risk]int
	digest                digestSum
	kept                  int
	seq                   int
}

// Total is the number of findings at risk on the ticket.
func (g *Group) Total() int { return g.OwnCount + g.SharedCount }

// belowTarget reports whether real traffic to the application is below
// its target post-quantum share: a reason for a ticket on its own.
func (g *Group) belowTarget() bool { return g.Traffic != nil && g.Traffic.BelowTarget }

// needed reports whether the application needs an open ticket: findings
// at risk, or real traffic below its target share.
func (g *Group) needed() bool { return g.Total() > 0 || g.belowTarget() }

// Digest identifies the group's findings, so unchanged tickets are left alone.
func (g *Group) Digest() string { return g.digest.String() }

func (g *Group) add(it plan.Item, limit int) {
	if g.Counts == nil {
		g.Counts = map[algo.Risk]int{}
	}
	g.Counts[it.Finding.Risk]++
	g.digest.add(it)
	g.seq++
	if it.System == "" || it.System == g.System.ID {
		g.OwnCount++
		g.Own = keepTop(g.Own, it, limit)
	} else {
		g.SharedCount++
		g.Shared = keepTop(g.Shared, it, limit)
	}
}

// keepTop keeps the limit highest-priority items, earlier ones first on a
// tie, as a sorted list (limits are small: tens of items).
func keepTop(items []plan.Item, it plan.Item, limit int) []plan.Item {
	i := sort.Search(len(items), func(i int) bool { return items[i].Priority.Score < it.Priority.Score })
	if i >= limit {
		return items
	}
	items = append(items, plan.Item{})
	copy(items[i+1:], items[i:])
	items[i] = it
	if len(items) > limit {
		items = items[:limit]
	}
	return items
}

// Collector builds ticket groups from plan items as they stream (pass
// Add as plan.BuildOptions.OnItem), then Groups finishes them.
type Collector struct {
	unassigned bool
	limit      int
	bySys      map[string]*Group
	gaps       map[string]*Group
}

// NewCollector starts collecting; limit is the findings listed per ticket
// (default 25).
func NewCollector(unassigned bool, limit int) *Collector {
	if limit <= 0 {
		limit = 25
	}
	return &Collector{unassigned: unassigned, limit: limit, bySys: map[string]*Group{}, gaps: map[string]*Group{}}
}

// Add takes one plan item and the place an unowned one is grouped under
// (plan.BuildOptions.OnItem gives both; "" derives it from the location).
// Every finding of one place lands on one ticket.
func (c *Collector) Add(it plan.Item, place string) {
	if it.Exception != "" || (it.Finding.Risk == algo.RiskNone && !it.Finding.QuantumVulnerable) {
		return
	}
	if it.System != "" {
		// A shared place is on every claiming application's ticket, so
		// none is closed while it is still at risk.
		for _, id := range append([]string{it.System}, it.SharedWith...) {
			g := c.bySys[id]
			if g == nil {
				g = &Group{Key: "rewrap:" + id, System: plan.System{ID: id}}
				c.bySys[id] = g
			}
			g.add(it, c.limit)
		}
		return
	}
	if !c.unassigned {
		return
	}
	if place == "" {
		place = plan.GapKey(it.Finding.Location, "")
	}
	if c.gaps[place] == nil {
		c.gaps[place] = &Group{Key: "rewrap:unowned:" + place, System: plan.System{ID: "unowned:" + place, Name: "Unowned: " + place}, Evidence: true}
	}
	c.gaps[place].add(it, c.limit)
}

// Groups returns one group per system of the plan, in the plan's order,
// then one per unowned place.
func (c *Collector) Groups(p *plan.Plan) []Group {
	names := map[string]string{}
	for _, st := range p.Systems {
		names[st.System.ID] = st.System.Name
	}
	var out []Group
	for _, st := range p.Systems {
		g := c.bySys[st.System.ID]
		if g == nil {
			g = &Group{Key: "rewrap:" + st.System.ID}
		}
		g.System, g.Evidence, g.Names = st.System, !st.NoEvidence, names
		g.Unscanned, g.UnscannedList = st.UnscannedCount, st.Unscanned
		out = append(out, *g)
	}
	places := make([]string, 0, len(c.gaps))
	for w := range c.gaps {
		places = append(places, w)
	}
	sort.Strings(places)
	for _, w := range places {
		out = append(out, *c.gaps[w])
	}
	return out
}

// Groups collects a plan's findings at risk into ticket groups: one per
// system, and with unassigned, one per unowned place. It reads p.Items, so
// the plan must keep every item; ticket sync over a large inventory uses a
// Collector instead.
func Groups(p *plan.Plan, unassigned bool) []Group {
	c := NewCollector(unassigned, 0)
	for _, it := range p.Items {
		c.Add(it, "")
	}
	return c.Groups(p)
}

// digestSum is an order-independent digest of a set of findings: the sum,
// lane by lane, of each finding's hash. It takes constant memory, unlike
// hashing a sorted list. Digests start with "v2-"; tickets written with an
// earlier digest are refreshed once.
type digestSum struct {
	lanes [4]uint64
	n     uint64
}

func (d *digestSum) add(it plan.Item) {
	h := sha256.Sum256([]byte(it.Finding.Location + "\x00" + it.Finding.Risk.String()))
	for i := range d.lanes {
		d.lanes[i] += binary.BigEndian.Uint64(h[i*8:])
	}
	d.n++
}

func (d digestSum) String() string {
	var b [40]byte
	for i, l := range d.lanes {
		binary.BigEndian.PutUint64(b[i*8:], l)
	}
	binary.BigEndian.PutUint64(b[32:], d.n)
	h := sha256.Sum256(b[:])
	return "v2-" + hex.EncodeToString(h[:8])
}

// trafficBelow marks a digest written while real traffic was below
// target; emptyDigest is the digest of no findings.
const trafficBelow = "-traffic-below"

var emptyDigest = digestSum{}.String()

// Digest identifies a set of findings as a group's digest does.
func Digest(items []plan.Item) string {
	var d digestSum
	for _, it := range items {
		d.add(it)
	}
	return d.String()
}

// Render writes a group's ticket.
func Render(g Group, o Options) Content {
	maxListed := o.MaxListed
	if maxListed <= 0 {
		maxListed = 25
	}
	counts := g.Counts
	if counts == nil {
		counts = map[algo.Risk]int{}
	}
	total := g.Total()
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
	if total > 0 {
		fmt.Fprintf(&b, "Rewrap found %d place(s) in %s protected by cryptography that is broken today or that a quantum computer will break", total, g.System.Name)
		if n := counts[algo.RiskCritical]; n > 0 {
			fmt.Fprintf(&b, " (%d critical)", n)
		}
		b.WriteString(".\n\n")
	} else if g.belowTarget() {
		fmt.Fprintf(&b, "Real traffic to %s uses a post-quantum key exchange less often than its target. No stored data or configuration finding is open; the work is enabling X25519MLKEM768 on its servers and updating the clients that do not offer it.\n\n", g.System.Name)
	}
	if g.System.Owner != "" {
		fmt.Fprintf(&b, "Owner: %s\n", g.System.Owner)
	}
	if g.System.Team != "" {
		fmt.Fprintf(&b, "Team: %s\n", g.System.Team)
	}
	if g.System.TargetDate != "" {
		fmt.Fprintf(&b, "Target date: %s\n", g.System.TargetDate)
	}
	own, shared := g.Own, g.Shared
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
	if len(own) > maxListed {
		own = own[:maxListed]
	}
	if len(shared) > maxListed {
		shared = shared[:maxListed]
	}
	if len(own) > 0 {
		b.WriteString("\nWhat to fix, highest priority first:\n")
		for _, it := range own {
			line(it)
		}
		if g.OwnCount > len(own) {
			fmt.Fprintf(&b, "- … and %d more (see the full plan)\n", g.OwnCount-len(own))
		}
	}
	if len(shared) > 0 {
		b.WriteString("\nShared with other applications. Their accountable owner fixes these; this ticket closes once a rescan shows them fixed:\n")
		for _, it := range shared {
			f := it.Finding
			fmt.Fprintf(&b, "- [%s] %s: fixed by %s", f.Risk, f.Location, name(it.System))
			if it.Owner != "" {
				fmt.Fprintf(&b, " (owner %s)", it.Owner)
			}
			b.WriteString("\n")
		}
		if g.SharedCount > len(shared) {
			fmt.Fprintf(&b, "- … and %d more (see the full plan)\n", g.SharedCount-len(shared))
		}
	}
	if t := g.Traffic; t != nil {
		if t.Target != nil {
			fmt.Fprintf(&b, "\nTarget: %s of connections post-quantum.", strconv.FormatFloat(*t.Target, 'f', -1, 64)+"%")
		}
		if t.Share != nil {
			fmt.Fprintf(&b, "\nReal traffic: %s of connections to this application's services used a post-quantum key exchange (%d of %d with a known key exchange)", strconv.FormatFloat(math.Round(*t.Share*10)/10, 'f', -1, 64)+"%", t.PQ, t.PQ+t.Classical)
		} else {
			fmt.Fprintf(&b, "\nReal traffic: %d connections, none saying which key exchange it used", t.Connections)
		}
		if t.SuspectPaths > 0 {
			fmt.Fprintf(&b, "; %d network path(s) may drop the larger post-quantum handshake: test each with rewrap pqcheck from that network before enabling it more widely (Traffic page)", t.SuspectPaths)
		}
		b.WriteString(".\n")
	}
	if o.ReportURL != "" {
		fmt.Fprintf(&b, "\nFull plan: %s\n", o.ReportURL)
	}
	fmt.Fprintf(&b, "\nThis ticket is managed by Rewrap (%s). It is updated when the findings change and resolved automatically when a rescan shows them fixed.\n", g.Key)
	sum := fmt.Sprintf("Quantum-vulnerable cryptography in %s: %d finding(s)", g.System.Name, total)
	if total == 0 && g.belowTarget() {
		sum = fmt.Sprintf("Post-quantum key exchange in %s: real traffic below target", g.System.Name)
	} else if g.belowTarget() {
		sum += ", real traffic below the post-quantum target"
	}
	if g.belowTarget() {
		prio = min(prio, 3)
	}
	if g.SharedCount > 0 {
		sum += fmt.Sprintf(" (%d shared)", g.SharedCount)
	}
	if n := counts[algo.RiskCritical]; n > 0 {
		sum += fmt.Sprintf(", %d critical", n)
	}
	digest := g.Digest()
	if g.belowTarget() {
		// Crossing the target changes the ticket; moving traffic numbers
		// alone do not.
		digest += trafficBelow
	}
	return Content{Key: g.Key, Summary: sum, Body: b.String(), Owner: g.System.Owner, Team: g.System.Team, Priority: prio, Digest: digest}
}

// legacyDigest reports a digest written before "v2-" digests.
func legacyDigest(d string) bool { return d != "" && !strings.HasPrefix(d, "v2-") }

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
	if o.PlaceRescanned == nil {
		o.PlaceRescanned = p.PlaceRescanned
	}
	return SyncGroups(ctx, tr, Groups(p, o.Unassigned), st, o)
}

// SyncGroups is Sync for groups a Collector built while the plan streamed.
func SyncGroups(ctx context.Context, tr Tracker, groups []Group, st State, o Options) ([]Action, error) {
	if o.MaxNew <= 0 {
		o.MaxNew = 25
	}
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	var actions []Action
	created := 0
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
		// The ticket was last written for traffic below target, and for
		// that alone when no finding was at risk.
		forTraffic := strings.HasSuffix(last.Digest, trafficBelow) || (t != nil && strings.HasSuffix(t.Digest, trafficBelow))
		trafficOnly := last.Digest == emptyDigest+trafficBelow || (t != nil && t.Digest == emptyDigest+trafficBelow)
		trafficMet := g.Traffic != nil && !g.Traffic.BelowTarget
		switch {
		case !g.needed() && (t == nil || !t.Open):
			continue // nothing to do, nothing open
		case !g.needed() && forTraffic && o.TrafficUnknown:
			a.Kind, a.Reason = "unchanged", "traffic data is not available right now, so the ticket opened for low post-quantum traffic stays open"
		case !g.needed() && forTraffic && g.Traffic == nil:
			// Its own traffic is gone from the data (its log source went
			// stale or was removed): that is no evidence it was fixed
			// (review HR-20).
			a.Kind, a.Reason = "unchanged", "no traffic data for this application now, so the ticket opened for low post-quantum traffic stays open"
		case !g.needed() && trafficOnly && trafficMet && g.Total() == 0:
			// Opened for traffic alone: traffic meeting the target is what
			// closes it, scanned or not.
			a.Kind, a.Reason = "close", "real traffic now meets its post-quantum target"
			if !o.DryRun {
				err = tr.Close(ctx, t, fmt.Sprintf("Rewrap: resolved automatically. Real traffic to %s now meets its post-quantum target (%s).", g.System.Name, o.Now.UTC().Format("2006-01-02 15:04 UTC")))
			}
		case !g.needed() && !g.Evidence:
			a.Kind, a.Reason = "unchanged", "no scan covers this application yet, so the ticket stays open"
		case !g.needed() && g.Unscanned > 0:
			a.Kind, a.Reason = "unchanged", fmt.Sprintf("%d place(s) of this application were not rescanned completely (%s), so the ticket stays open", g.Unscanned, strings.Join(g.UnscannedList[:min(3, len(g.UnscannedList))], ", "))
		case !g.needed():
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
			a.Kind, a.Reason = "create", fmt.Sprintf("%d finding(s) at risk", g.Total())
			if g.Total() == 0 {
				a.Reason = "real traffic below its post-quantum target"
			}
			if t != nil {
				a.Kind, a.Reason = "reopen", fmt.Sprintf("%s was closed, but %d finding(s) are still at risk", t.Ref, g.Total())
				c.Body = fmt.Sprintf("Follows %s, which was closed while findings remained.\n\n", t.Ref) + c.Body
				if g.Total() == 0 {
					a.Reason = fmt.Sprintf("%s was closed, but real traffic is still below its post-quantum target", t.Ref)
					c.Body = fmt.Sprintf("Follows %s, which was closed while real traffic was still below its post-quantum target.\n\n", t.Ref) + strings.TrimPrefix(c.Body, fmt.Sprintf("Follows %s, which was closed while findings remained.\n\n", t.Ref))
				}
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
			if !o.KeepUnchanged {
				continue
			}
			a.Kept = true
		case legacyDigest(last.Digest) || legacyDigest(t.Digest):
			// Written before digests were "v2-": the findings may well be
			// the same, so refresh the ticket once without saying they
			// changed.
			a.Kind, a.Reason = "update", "refreshed once after a Rewrap upgrade (new findings digest)"
			if !o.DryRun {
				if err = tr.Update(ctx, t, c, fmt.Sprintf("Rewrap: ticket refreshed after an upgrade of Rewrap (%s); this does not by itself mean the findings changed. %d at risk now.", o.Now.UTC().Format("2006-01-02"), g.Total())); err == nil {
					st[g.Key] = StateEntry{Ticket: t.Ref, Digest: c.Digest, Synced: o.Now}
				}
			}
		default:
			a.Kind, a.Reason = "update", fmt.Sprintf("findings changed: now %d at risk", g.Total())
			if !o.DryRun {
				if err = tr.Update(ctx, t, c, fmt.Sprintf("Rewrap: findings changed (%s): %d at risk now.", o.Now.UTC().Format("2006-01-02"), g.Total())); err == nil {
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
		w, unowned := strings.CutPrefix(name, "unowned:")
		if unowned {
			name = "Unowned: " + w
		}
		a := Action{Kind: "close", Key: key, System: name, Ticket: t.Ref, URL: t.URL,
			Reason: "no longer at risk, or now part of an application with its own ticket"}
		if unowned {
			// Not seeing an unowned place is no evidence it was fixed:
			// it may simply not have been rescanned, or this sync may not
			// manage unowned places at all.
			switch {
			case !o.Unassigned:
				continue // managed only by syncs with unowned places on; left as is
			case o.PlaceRescanned == nil || !o.PlaceRescanned(w):
				a.Kind, a.Reason = "unchanged", "no longer reported, but this place was not rescanned completely, so the ticket stays open"
				actions = append(actions, a)
				continue
			}
		}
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
