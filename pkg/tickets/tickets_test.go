// SPDX-License-Identifier: FSL-1.1-ALv2

package tickets

import (
	"context"
	"fmt"
	"net/http/httptest"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/plan"
	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/pkg/tickets/trackertest"
)

// ---------------------------------------------------------------- plans

var rsa = []algo.Info{algo.Classify("RSA-2048")}

func finding(loc string, risk algo.Risk) scan.Finding {
	return scan.Finding{Location: loc, Risk: risk, QuantumVulnerable: true, Algorithms: rsa, Advice: "re-encrypt with a post-quantum policy"}
}

var systems = []plan.System{
	{ID: "payments", Name: "Payments API", Owner: "Priya Shah", Team: "Payments Platform", Patterns: []string{"host:pay-01"}},
	{ID: "hr", Name: "HR System", Owner: "Tom Becker", Team: "People Systems", Patterns: []string{"host:hr-01"}},
	{ID: "never", Name: "Never Scanned", Owner: "Ann", Team: "People Systems", Patterns: []string{"host:ghost"}},
}

func build(findings ...scan.Finding) *plan.Plan {
	return plan.Build([]*scan.Result{{Source: "x", Findings: findings}}, systems, nil, time.Now())
}

func kinds(as []Action) string {
	var s []string
	for _, a := range as {
		s = append(s, a.Kind+":"+a.System)
		if a.Error != "" {
			s = append(s, "error:"+a.Error)
		}
	}
	return strings.Join(s, " ")
}

// lifecycle runs a ticket's whole life against a tracker and checks each
// step. writes reports how many writes the tracker has seen; closeByHand
// closes a ticket as a person would.
func lifecycle(t *testing.T, tr Tracker, writes func() int, closeByHand func(ref string)) {
	ctx := context.Background()
	st := State{}
	o := Options{Unassigned: true, ReportURL: "https://rewrap.example.com/#/plan"}

	// 1. First sync: a ticket per application at risk and per unowned place.
	p := build(finding("tls://pay-01.corp:443", algo.RiskCritical), finding("tls://pay-01.corp:8443", algo.RiskHigh),
		finding("ssh://hr-01:22", algo.RiskHigh), finding("tls://shadow.corp:443", algo.RiskCritical))
	as, err := Sync(ctx, tr, p, st, o)
	if err != nil {
		t.Fatal(err)
	}
	if got := kinds(as); got != "create:Payments API create:HR System create:Unowned: host:shadow.corp" {
		t.Fatalf("first sync: %s", got)
	}
	if !strings.Contains(as[0].Summary, "2 finding(s), 1 critical") || as[0].Ticket == "" || as[0].URL == "" {
		t.Fatalf("first ticket: %+v", as[0])
	}

	// 2. Same findings: nothing is written.
	w := writes()
	if as, _ = Sync(ctx, tr, p, st, o); kinds(as) != "" || writes() != w {
		t.Fatalf("unchanged sync wrote: %s (%d writes)", kinds(as), writes()-w)
	}
	// 3. Even without local state: the tracker remembers, no duplicates.
	if as, _ = Sync(ctx, tr, p, State{}, o); kinds(as) != "" || writes() != w {
		t.Fatalf("sync without state: %s (%d writes)", kinds(as), writes()-w)
	}

	// 4. One payments finding fixed: the ticket is updated, not duplicated.
	p = build(finding("tls://pay-01.corp:443", algo.RiskCritical), finding("ssh://hr-01:22", algo.RiskHigh), finding("tls://shadow.corp:443", algo.RiskCritical))
	if as, _ = Sync(ctx, tr, p, st, o); kinds(as) != "update:Payments API" {
		t.Fatalf("after a fix: %s", kinds(as))
	}

	// 5. HR fixed and rescanned: its ticket is resolved.
	p = build(finding("tls://pay-01.corp:443", algo.RiskCritical), finding("tls://shadow.corp:443", algo.RiskCritical),
		scan.Finding{Location: "ssh://hr-01:22", Risk: algo.RiskNone})
	as, _ = Sync(ctx, tr, p, st, o)
	if kinds(as) != "close:HR System" {
		t.Fatalf("after HR fixed: %s", kinds(as))
	}
	hrRef := as[0].Ticket
	if found, _ := tr.Find(ctx, "rewrap:hr"); found == nil || found.Open {
		t.Fatalf("HR ticket still open: %+v", found)
	}

	// 6. A person closes the payments ticket while its finding remains: a new
	// ticket follows it, and says so.
	pay, _ := tr.Find(ctx, "rewrap:payments")
	closeByHand(pay.Ref)
	as, _ = Sync(ctx, tr, p, st, o)
	if kinds(as) != "reopen:Payments API" || as[0].Ticket == pay.Ref {
		t.Fatalf("after a hand close: %s %+v", kinds(as), as)
	}
	if again, _ := Sync(ctx, tr, p, st, o); kinds(again) != "" {
		t.Fatalf("reopened ticket recreated: %s", kinds(again))
	}

	_ = hrRef
	// 8. Dry run: actions are reported, nothing is written.
	w = writes()
	p = build(finding("tls://pay-01.corp:443", algo.RiskCritical), finding("ssh://hr-01:22", algo.RiskCritical), finding("tls://new.corp:443", algo.RiskHigh))
	as, _ = Sync(ctx, tr, p, st, Options{DryRun: true, Unassigned: true})
	// The shadow server is simply missing from these scans: no evidence
	// it was fixed, so its ticket stays open.
	if kinds(as) != "reopen:HR System create:Unowned: host:new.corp unchanged:Unowned: host:shadow.corp" {
		t.Fatalf("dry run: %s", kinds(as))
	}
	if writes() != w {
		t.Fatalf("dry run wrote %d times", writes()-w)
	}
	// 9. The shadow server fixed and rescanned: its ticket closes even
	// though the place has nothing at risk left in the plan.
	p = build(finding("tls://pay-01.corp:443", algo.RiskCritical), scan.Finding{Location: "tls://shadow.corp:443", Risk: algo.RiskNone})
	if as, _ = Sync(ctx, tr, p, st, o); kinds(as) != "close:Unowned: host:shadow.corp" {
		t.Fatalf("unowned place fixed: %s", kinds(as))
	}
	if sh, _ := tr.Find(ctx, "rewrap:unowned:host:shadow.corp"); sh == nil || sh.Open {
		t.Fatalf("shadow ticket: %+v", sh)
	}
	// 10. The flood guard.
	p = build(finding("tls://pay-01.corp:443", algo.RiskCritical), finding("ssh://hr-01:22", algo.RiskCritical), finding("tls://new.corp:443", algo.RiskHigh))
	as, _ = Sync(ctx, tr, p, st, Options{MaxNew: 1, Unassigned: true})
	if !strings.Contains(kinds(as), "skip:") {
		t.Fatalf("max new not applied: %s", kinds(as))
	}
}

func TestJiraLifecycle(t *testing.T) {
	f := &trackertest.Jira{Email: "bot@example.com", Token: "tok", Project: "SEC"}
	srv := httptest.NewServer(f)
	defer srv.Close()
	j := &Jira{BaseURL: srv.URL, Email: "bot@example.com", Token: "tok", Project: "SEC", Labels: []string{"quantum-readiness"},
		Assignees: map[string]string{"Priya Shah": "acct-priya"}}
	lifecycle(t, j, func() int { f.Lock(); defer f.Unlock(); return f.Writes }, func(ref string) {
		f.Lock()
		defer f.Unlock()
		for _, i := range f.Issues {
			if i.Key == ref {
				i.Done = true
			}
		}
	})
	f.Lock()
	defer f.Unlock()
	pay := f.Issues[0]
	if pay.Assignee != "acct-priya" || pay.Priority != "Highest" || !contains(pay.Labels, "quantum-readiness") || !contains(pay.Labels, "rewrap-payments") {
		t.Fatalf("payments issue: %+v", pay)
	}
	if len(pay.Comments) == 0 || !strings.Contains(pay.Comments[0], "findings changed") {
		t.Fatalf("update left no comment: %v", pay.Comments)
	}
	hr := f.Issues[1]
	if !hr.Done || !strings.Contains(strings.Join(hr.Comments, " "), "resolved automatically") {
		t.Fatalf("hr issue: %+v", hr)
	}
}

func TestServiceNowLifecycle(t *testing.T) {
	f := &trackertest.ServiceNow{Token: "sn-token", Groups: map[string]string{"Payments Platform": "g1", "People Systems": "g2", "Security Operations": "g3"}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	s := &ServiceNow{BaseURL: srv.URL, Token: "sn-token", Fields: map[string]string{"category": "security", "assignment_group": "Security Operations"}}
	lifecycle(t, s, func() int { f.Lock(); defer f.Unlock(); return f.Writes }, func(ref string) {
		f.Lock()
		defer f.Unlock()
		for _, r := range f.Records {
			if r["number"] == ref {
				r["active"], r["state"] = "false", "7"
			}
		}
	})
	f.Lock()
	defer f.Unlock()
	pay := f.Records[0]
	if pay["correlation_id"] != "rewrap:payments" || pay["category"] != "security" || pay["urgency"] != "1" || pay["assigned_to"] != "Priya Shah" {
		t.Fatalf("payments record: %v", pay)
	}
	if !strings.Contains(pay["work_notes"], "findings changed") {
		t.Fatalf("update note: %q", pay["work_notes"])
	}
	hr := f.Records[1]
	if hr["active"] != "false" || hr["state"] != "6" || hr["close_code"] == "" || !strings.Contains(hr["close_notes"], "resolved automatically") {
		t.Fatalf("hr record: %v", hr)
	}
	// Unowned places go to the configured default group.
	if f.Records[2]["assignment_group"] != "g3" {
		t.Fatalf("unowned record group: %v", f.Records[2])
	}
}

func TestTrackerErrorsAreReported(t *testing.T) {
	f := &trackertest.ServiceNow{Token: "sn-token", Groups: map[string]string{}} // no groups: assignment fails
	srv := httptest.NewServer(f)
	defer srv.Close()
	s := &ServiceNow{BaseURL: srv.URL, Token: "sn-token"}
	as, err := Sync(context.Background(), s, build(finding("tls://pay-01:443", algo.RiskHigh)), State{}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(as) != 1 || !strings.Contains(as[0].Error, "Invalid group: Payments Platform") {
		t.Fatalf("error not reported: %+v", as)
	}
	bad := &ServiceNow{BaseURL: srv.URL, Token: "wrong"}
	if _, err := Sync(context.Background(), bad, build(finding("tls://pay-01:443", algo.RiskHigh)), State{}, Options{}); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("bad credentials: %v", err)
	}
}

func TestRender(t *testing.T) {
	p := build(finding("tls://pay-01:443", algo.RiskCritical), finding("tls://pay-01:8443", algo.RiskMedium))
	g := Groups(p, false)[0]
	c := Render(g, Options{MaxListed: 1, ReportURL: "https://r.example/#/plan"})
	for _, want := range []string{"Owner: Priya Shah", "Team: Payments Platform", "[critical] tls://pay-01:443 (RSA-2048)", "… and 1 more", "https://r.example/#/plan", "rewrap:payments"} {
		if !strings.Contains(c.Body, want) {
			t.Errorf("body lacks %q:\n%s", want, c.Body)
		}
	}
	if c.Priority != 1 || c.Digest != g.Digest() {
		t.Fatalf("content: %+v", c)
	}
	if j := (&Jira{}).keyLabel("rewrap:unowned:host:shadow.corp"); strings.ContainsAny(j, " :") {
		t.Fatalf("label %q", j)
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func TestCheck(t *testing.T) {
	ctx := context.Background()
	jf := &trackertest.Jira{Email: "bot@example.com", Token: "tok", Project: "SEC"}
	js := httptest.NewServer(jf)
	defer js.Close()
	msg, err := (&Jira{BaseURL: js.URL, Email: "bot@example.com", Token: "tok", Project: "SEC"}).Check(ctx)
	if err != nil || !strings.Contains(msg, "Rewrap Bot") || !strings.Contains(msg, "SEC") {
		t.Fatalf("jira check: %q %v", msg, err)
	}
	if _, err := (&Jira{BaseURL: js.URL, Email: "bot@example.com", Token: "wrong", Project: "SEC"}).Check(ctx); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("wrong token: %v", err)
	}
	if _, err := (&Jira{BaseURL: js.URL, Email: "bot@example.com", Token: "tok", Project: "NOPE"}).Check(ctx); err == nil || !strings.Contains(err.Error(), "NOPE") {
		t.Fatalf("missing project: %v", err)
	}
	if jf.Writes != 0 {
		t.Fatalf("check wrote %d times", jf.Writes)
	}

	sf := &trackertest.ServiceNow{Token: "sn"}
	ss := httptest.NewServer(sf)
	defer ss.Close()
	if msg, err := (&ServiceNow{BaseURL: ss.URL, Token: "sn"}).Check(ctx); err != nil || !strings.Contains(msg, "incident") {
		t.Fatalf("servicenow check: %q %v", msg, err)
	}
	if _, err := (&ServiceNow{BaseURL: ss.URL, Token: "bad"}).Check(ctx); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("servicenow wrong token: %v", err)
	}
	if sf.Writes != 0 {
		t.Fatalf("check wrote %d times", sf.Writes)
	}
}

// B8: a place two applications share is on both tickets, owned by the
// platform team on one and marked as shared on the other; one clean rescan
// closes both.
func TestSharedFindingsTickets(t *testing.T) {
	ctx := context.Background()
	f := &trackertest.Jira{Email: "bot@example.com", Token: "tok", Project: "SEC"}
	srv := httptest.NewServer(f)
	defer srv.Close()
	j := &Jira{BaseURL: srv.URL, Email: "bot@example.com", Token: "tok", Project: "SEC"}
	sys := []plan.System{
		{ID: "billing", Name: "Billing", Owner: "Ann", Patterns: []string{"host:files-01"}},
		{ID: "storage", Name: "Storage platform", Owner: "Sam", Patterns: []string{"host:files-01"}, Platform: true},
	}
	at := func(fs ...scan.Finding) *plan.Plan {
		return plan.Build([]*scan.Result{{Source: "x", Findings: fs}}, sys, nil, time.Now())
	}
	st := State{}
	as, err := Sync(ctx, j, at(finding("tls://files-01:443", algo.RiskCritical)), st, Options{})
	if err != nil {
		t.Fatal(err)
	}
	sorted := func(as []Action) string {
		k := strings.Fields(kinds(as))
		sort.Strings(k)
		return strings.Join(k, " ")
	}
	if got := sorted(as); got != "create:Billing create:Storage platform" {
		t.Fatalf("first sync: %s", got)
	}
	var billing, storage *trackertest.Issue
	for _, i := range f.Issues {
		switch {
		case strings.Contains(i.Summary, "Billing"):
			billing = i
		case strings.Contains(i.Summary, "Storage"):
			storage = i
		}
	}
	if billing == nil || storage == nil || !strings.Contains(billing.Summary, "(1 shared)") || strings.Contains(storage.Summary, "shared") {
		t.Fatalf("summaries: %+v %+v", billing, storage)
	}
	// The rescan shows the fix: both tickets close.
	fixed := finding("tls://files-01:443", algo.RiskNone)
	fixed.QuantumVulnerable = false
	as, err = Sync(ctx, j, at(fixed), st, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := sorted(as); got != "close:Billing close:Storage platform" {
		t.Fatalf("after the fix: %s", got)
	}
}

func TestRenderShared(t *testing.T) {
	sys := []plan.System{
		{ID: "billing", Name: "Billing", Owner: "Ann", Patterns: []string{"host:files-01"}},
		{ID: "storage", Name: "Storage platform", Owner: "Sam", Patterns: []string{"host:files-01"}, Platform: true},
	}
	p := plan.Build([]*scan.Result{{Source: "x", Findings: []scan.Finding{finding("tls://files-01:443", algo.RiskCritical)}}}, sys, nil, time.Now())
	var gb, gs Group
	for _, g := range Groups(p, false) {
		switch g.System.ID {
		case "billing":
			gb = g
		case "storage":
			gs = g
		}
	}
	b := Render(gb, Options{}).Body
	if !strings.Contains(b, "Shared with other applications") || !strings.Contains(b, "fixed by Storage platform (owner Sam)") || strings.Contains(b, "What to fix") {
		t.Fatalf("billing ticket:\n%s", b)
	}
	s := Render(gs, Options{}).Body
	if !strings.Contains(s, "What to fix") || !strings.Contains(s, "[shared with Billing]") {
		t.Fatalf("storage ticket:\n%s", s)
	}
}

// Ticket groups built while the plan streams match those built from the
// whole plan, and keep only the findings a ticket lists, however many are
// at risk (C2 follow-up: ticket sync at scale).
func TestStreamedGroupsMatchAndStayBounded(t *testing.T) {
	var fs []scan.Finding
	for i := range 20000 {
		r := algo.RiskHigh
		if i%7 == 0 {
			r = algo.RiskCritical
		}
		fs = append(fs, finding(fmt.Sprintf("tls://pay-01:%d", 1000+i), r))
		fs = append(fs, finding(fmt.Sprintf("tls://orphan-%d.example:443", i%50), r))
	}
	results := []*scan.Result{{Source: "x", Findings: fs}}
	full := Groups(plan.Build(results, systems, nil, time.Now()), true)
	col := NewCollector(true, 25)
	p := plan.BuildSeq(slices.Values(results), systems, nil, time.Now(), plan.BuildOptions{MaxItems: 1, OnItem: col.Add})
	streamed := col.Groups(p)
	if len(p.Items) != 1 {
		t.Fatalf("the streamed plan kept %d items", len(p.Items))
	}
	if len(full) != len(streamed) {
		t.Fatalf("%d groups from the plan, %d streamed", len(full), len(streamed))
	}
	for i := range full {
		a, b := Render(full[i], Options{}), Render(streamed[i], Options{})
		if a != b {
			t.Errorf("group %s differs:\n%s\n---\n%s", full[i].Key, a.Body, b.Body)
		}
		if len(streamed[i].Own) > 25 || len(streamed[i].Shared) > 25 {
			t.Errorf("group %s kept %d items", streamed[i].Key, len(streamed[i].Own))
		}
	}
	if pay := streamed[0]; pay.Key != "rewrap:payments" || pay.Total() != 20000 {
		t.Fatalf("payments group: %s %d", pay.Key, pay.Total())
	}
}

// A ticket written with a digest from before v2 digests is refreshed once
// with a note that does not claim the findings changed, then left alone.
func TestLegacyDigestRefreshedOnce(t *testing.T) {
	f := &trackertest.Jira{Email: "bot@example.com", Token: "tok", Project: "SEC"}
	srv := httptest.NewServer(f)
	defer srv.Close()
	j := &Jira{BaseURL: srv.URL, Email: "bot@example.com", Token: "tok", Project: "SEC"}
	p := build(finding("tls://pay-01:443", algo.RiskCritical))
	st := State{}
	if _, err := Sync(context.Background(), j, p, st, Options{}); err != nil {
		t.Fatal(err)
	}
	// As earlier versions wrote them: a 16-hex digest, in state and label.
	for k, e := range st {
		e.Digest = "0123456789abcdef"
		st[k] = e
	}
	f.Lock()
	for _, i := range f.Issues {
		for n, l := range i.Labels {
			if strings.HasPrefix(l, "rewrap-digest-") {
				i.Labels[n] = "rewrap-digest-0123456789abcdef"
			}
		}
	}
	f.Unlock()
	acts, err := Sync(context.Background(), j, p, st, Options{})
	if err != nil || len(acts) != 1 || acts[0].Kind != "update" || !strings.Contains(acts[0].Reason, "after a Rewrap upgrade") {
		t.Fatalf("first sync after the upgrade: %v %+v", err, acts)
	}
	f.Lock()
	note := strings.Join(f.Issues[0].Comments, " ")
	f.Unlock()
	if strings.Contains(note, "Rewrap: findings changed") || !strings.Contains(note, "does not by itself mean the findings changed") {
		t.Fatalf("comment: %q", note)
	}
	acts, _ = Sync(context.Background(), j, p, st, Options{})
	if strings.Contains(kinds(acts), "update") {
		t.Fatalf("refreshed twice: %s", kinds(acts))
	}
}

// Phase H6c: a ticket says what traffic logs show for its application,
// without the traffic changing its digest (so traffic alone does not
// update the ticket).
func TestRenderTraffic(t *testing.T) {
	share := 62.5
	g := Group{Key: "rewrap:web", System: plan.System{ID: "web", Name: "Web shop"}}
	plain := Render(g, Options{})
	g.Traffic = &plan.AppTraffic{System: "web", CoverageCounts: scan.CoverageCounts{Connections: 8, PQ: 5, Classical: 3}, Share: &share, SuspectPaths: 2}
	c := Render(g, Options{})
	if !strings.Contains(c.Body, "Real traffic: 62.5% of connections") || !strings.Contains(c.Body, "(5 of 8 with a known key exchange)") || !strings.Contains(c.Body, "2 network path(s) may drop") {
		t.Errorf("body:\n%s", c.Body)
	}
	if c.Digest != plain.Digest {
		t.Error("traffic changed the ticket's digest")
	}
}

// Phase H7: an application with no findings but real traffic below its
// post-quantum target gets a ticket; an unchanged sync leaves it; reaching
// the target closes it.
func TestTrafficBelowTargetTicket(t *testing.T) {
	ctx := context.Background()
	f := &trackertest.Jira{Email: "bot@example.com", Token: "tok", Project: "SEC"}
	srv := httptest.NewServer(f)
	defer srv.Close()
	j := &Jira{BaseURL: srv.URL, Email: "bot@example.com", Token: "tok", Project: "SEC"}
	target, low, high := 80.0, 55.0, 90.0
	group := func(share *float64, below bool) []Group {
		return []Group{{Key: "rewrap:shop", System: plan.System{ID: "shop", Name: "Shop"}, Evidence: true,
			Traffic: &plan.AppTraffic{System: "shop", CoverageCounts: scan.CoverageCounts{Connections: 20, PQ: 11, Classical: 9}, Share: share, Target: &target, BelowTarget: below}}}
	}
	st := State{}
	as, err := SyncGroups(ctx, j, group(&low, true), st, Options{})
	if err != nil || kinds(as) != "create:Shop" || as[0].Reason != "real traffic below its post-quantum target" {
		t.Fatalf("below target: %v %+v", err, as)
	}
	issue := f.Snapshot()[0]
	if !strings.Contains(issue.Summary, "real traffic below target") || !strings.Contains(fmt.Sprint(issue.Description), "Target: 80% of connections post-quantum") {
		t.Fatalf("issue: %s\n%s", issue.Summary, issue.Description)
	}
	if as, _ = SyncGroups(ctx, j, group(&low, true), st, Options{}); kinds(as) != "" {
		t.Fatalf("unchanged sync: %s", kinds(as))
	}
	if as, _ = SyncGroups(ctx, j, group(&high, false), st, Options{}); kinds(as) != "close:Shop" {
		t.Fatalf("target reached: %s", kinds(as))
	}
}

// Review HR-11: a ticket opened for traffic alone stays open while traffic
// data is missing, closes once traffic meets its target even when the
// application has no scan evidence, and a reopen says traffic, not
// "0 finding(s)".
func TestTrafficTicketEdges(t *testing.T) {
	ctx := context.Background()
	f := &trackertest.Jira{Email: "bot@example.com", Token: "tok", Project: "SEC"}
	srv := httptest.NewServer(f)
	defer srv.Close()
	j := &Jira{BaseURL: srv.URL, Email: "bot@example.com", Token: "tok", Project: "SEC"}
	target, low, high := 80.0, 55.0, 90.0
	group := func(share *float64, below bool, traffic bool) []Group {
		g := Group{Key: "rewrap:shop", System: plan.System{ID: "shop", Name: "Shop"}} // no scan evidence
		if traffic {
			g.Traffic = &plan.AppTraffic{System: "shop", CoverageCounts: scan.CoverageCounts{Connections: 20, PQ: 11, Classical: 9}, Share: share, Target: &target, BelowTarget: below}
		}
		return []Group{g}
	}
	st := State{}
	if as, _ := SyncGroups(ctx, j, group(&low, true, true), st, Options{}); kinds(as) != "create:Shop" {
		t.Fatalf("create: %s", kinds(as))
	}
	// Traffic data missing: stays open.
	as, _ := SyncGroups(ctx, j, group(nil, false, false), st, Options{TrafficUnknown: true, KeepUnchanged: true})
	if len(as) != 1 || as[0].Kind != "unchanged" || !strings.Contains(as[0].Reason, "traffic data is not available") {
		t.Fatalf("missing data: %+v", as)
	}
	// Traffic meets the target, no scan evidence: closes.
	if as, _ = SyncGroups(ctx, j, group(&high, false, true), st, Options{}); kinds(as) != "close:Shop" {
		t.Fatalf("target met without evidence: %+v", as)
	}
	// Below again: reopened, worded for traffic.
	as, _ = SyncGroups(ctx, j, group(&low, true, true), st, Options{})
	if len(as) != 1 || as[0].Kind != "reopen" || strings.Contains(as[0].Reason, "finding") || !strings.Contains(as[0].Reason, "traffic is still below") {
		t.Fatalf("reopen: %+v", as)
	}
}

// Review HR-20: when an application's own traffic disappears (a stale or
// removed source) while other traffic is known, its traffic ticket stays
// open instead of closing as "no findings at risk".
func TestTrafficTicketTrafficVanishes(t *testing.T) {
	ctx := context.Background()
	f := &trackertest.Jira{Email: "bot@example.com", Token: "tok", Project: "SEC"}
	srv := httptest.NewServer(f)
	defer srv.Close()
	j := &Jira{BaseURL: srv.URL, Email: "bot@example.com", Token: "tok", Project: "SEC"}
	target, low := 80.0, 10.0
	g := Group{Key: "rewrap:shop", System: plan.System{ID: "shop", Name: "Shop"}, Evidence: true,
		Traffic: &plan.AppTraffic{System: "shop", CoverageCounts: scan.CoverageCounts{Connections: 10, PQ: 1, Classical: 9}, Share: &low, Target: &target, BelowTarget: true}}
	st := State{}
	if as, _ := SyncGroups(ctx, j, []Group{g}, st, Options{}); kinds(as) != "create:Shop" {
		t.Fatalf("create: %s", kinds(as))
	}
	g.Traffic = nil
	as, _ := SyncGroups(ctx, j, []Group{g}, st, Options{KeepUnchanged: true})
	if len(as) != 1 || as[0].Kind != "unchanged" || !strings.Contains(as[0].Reason, "no traffic data for this application") {
		t.Fatalf("vanished traffic: %+v", as)
	}
}
