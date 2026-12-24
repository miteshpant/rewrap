// SPDX-License-Identifier: FSL-1.1-ALv2

package tickets

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/plan"
	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/pkg/tickets/trackertest"
)

// A key holding ServiceNow query syntax (a folder or system id with
// "^ORactive=true") must not find, and so must never close, another
// team's incident.
func TestServiceNowKeyCannotInjectQuery(t *testing.T) {
	f := &trackertest.ServiceNow{Token: "t", Groups: map[string]string{}}
	f.Records = append(f.Records, map[string]string{"sys_id": "victim", "number": "INC0000001", "active": "true", "state": "1", "correlation_id": "someone-else"})
	srv := httptest.NewServer(f)
	defer srv.Close()
	s := &ServiceNow{BaseURL: srv.URL, Token: "t"}
	ctx := context.Background()
	for _, key := range []string{"rewrap:pay^ORactive=true", "rewrap:unowned:/srv/x^ORactive=true^ORDERBYDESCsys_created_on", "rewrap:x^NQactive=true"} {
		tk, err := s.Find(ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		if tk != nil {
			t.Fatalf("%s found %+v", key, tk)
		}
	}
	// An orphan ticket remembered under such a key is not closed either.
	st := State{"rewrap:unowned:/srv/x^ORactive=true": {Ticket: "INC0000001"}}
	if _, err := SyncGroups(ctx, s, nil, st, Options{Unassigned: true}); err != nil {
		t.Fatal(err)
	}
	f.Lock()
	victim := f.Records[0]["active"]
	// A literal caret still finds its own ticket.
	f.Records = append(f.Records, map[string]string{"sys_id": "own", "number": "INC0000002", "active": "true", "state": "1", "correlation_id": "rewrap:a^b"})
	f.Unlock()
	if victim != "true" {
		t.Fatalf("victim incident changed: %v", victim)
	}
	if tk, err := s.Find(ctx, "rewrap:a^b"); err != nil || tk == nil || tk.Ref != "INC0000002" {
		t.Fatalf("own ticket: %+v %v", tk, err)
	}
}

// A ticket closes only when every place of the application was rescanned
// by a complete scan: a host left out of the scans, or one that could not
// be reached, is no evidence that it was fixed.
func TestTicketStaysOpenUntilEveryPlaceRescanned(t *testing.T) {
	ctx := context.Background()
	sys := []plan.System{{ID: "pay", Name: "Payments", Owner: "Priya", Patterns: []string{"host:pay-a", "host:pay-b"}}}
	f := &trackertest.ServiceNow{Token: "t", Groups: map[string]string{}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	s := &ServiceNow{BaseURL: srv.URL, Token: "t"}
	st := State{}
	at := func(loc string) scan.Finding {
		return scan.Finding{Location: loc, Risk: algo.RiskCritical, QuantumVulnerable: true, Algorithms: rsa}
	}
	clean := func(loc string) scan.Finding { return scan.Finding{Location: loc, Risk: algo.RiskNone} }
	sync := func(results ...*scan.Result) []Action {
		t.Helper()
		as, err := Sync(ctx, s, plan.Build(results, sys, nil, time.Now()), st, Options{})
		if err != nil {
			t.Fatal(err)
		}
		return as
	}
	if got := kinds(sync(&scan.Result{Source: "tls://pay-a:443", Findings: []scan.Finding{at("tls://pay-a:443")}},
		&scan.Result{Source: "tls://pay-b:443", Findings: []scan.Finding{at("tls://pay-b:443")}})); got != "create:Payments" {
		t.Fatalf("first sync: %s", got)
	}
	// pay-a fixed, pay-b not in this run at all.
	p := plan.Build([]*scan.Result{{Source: "tls://pay-a:443", Findings: []scan.Finding{clean("tls://pay-a:443")}}}, sys, nil, time.Now())
	if p.Systems[0].Progress == 100 || p.Totals.Progress == 100 || p.Systems[0].UnscannedCount != 1 || p.Systems[0].Unscanned[0] != "host:pay-b" {
		t.Fatalf("progress without evidence: %+v totals %+v", p.Systems[0], p.Totals)
	}
	if got := kinds(sync(&scan.Result{Source: "tls://pay-a:443", Findings: []scan.Finding{clean("tls://pay-a:443")}})); !strings.HasPrefix(got, "unchanged:") {
		t.Fatalf("closed with pay-b not rescanned: %s", got)
	}
	// pay-b unreachable: a scan with errors and no findings.
	down := &scan.Result{Source: "tls://pay-b:443", Assessment: scan.AssessmentNone, ErrorList: []string{"connection refused"}, Summary: scan.Summary{Errors: 1, Objects: 1}}
	if got := kinds(sync(&scan.Result{Source: "tls://pay-a:443", Findings: []scan.Finding{clean("tls://pay-a:443")}}, down)); !strings.HasPrefix(got, "unchanged:") {
		t.Fatalf("closed with pay-b unreachable: %s", got)
	}
	// Both rescanned and clean: closed.
	if got := kinds(sync(&scan.Result{Source: "tls://pay-a:443", Findings: []scan.Finding{clean("tls://pay-a:443")}},
		&scan.Result{Source: "tls://pay-b:443", Findings: []scan.Finding{clean("tls://pay-b:443")}})); got != "close:Payments" {
		t.Fatalf("after both fixed: %s", got)
	}
}

// A sync without unowned places must leave tickets for unowned places, opened
// by an earlier sync with them, as they are.
func TestSyncWithoutUnassignedLeavesUnownedTickets(t *testing.T) {
	ctx := context.Background()
	f := &trackertest.ServiceNow{Token: "t", Groups: map[string]string{"Payments Platform": "g1", "People Systems": "g2"}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	s := &ServiceNow{BaseURL: srv.URL, Token: "t"}
	st := State{}
	p := build(finding("tls://pay-01:443", algo.RiskHigh), finding("tls://shadow.corp:443", algo.RiskCritical), finding("/srv/Платежи/key.pem", algo.RiskHigh))
	if _, err := Sync(ctx, s, p, st, Options{Unassigned: true}); err != nil {
		t.Fatal(err)
	}
	as, err := Sync(ctx, s, p, st, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range as {
		if a.Kind == "close" {
			t.Fatalf("closed without --unassigned: %+v", a)
		}
	}
	f.Lock()
	defer f.Unlock()
	for _, r := range f.Records {
		if r["active"] != "true" {
			t.Fatalf("ticket closed: %v", r)
		}
	}
}

// Places whose keys differ only in what a Jira label cannot hold (case,
// spaces, letters of other scripts) keep separate tickets.
func TestJiraLabelsKeepPlacesApart(t *testing.T) {
	ctx := context.Background()
	f := &trackertest.Jira{Email: "bot@example.com", Token: "tok", Project: "SEC"}
	srv := httptest.NewServer(f)
	defer srv.Close()
	j := &Jira{BaseURL: srv.URL, Email: "bot@example.com", Token: "tok", Project: "SEC"}
	pairs := [][2]string{
		{"rewrap:unowned:/srv/Pay", "rewrap:unowned:/srv/pay"},
		{"rewrap:unowned:/srv/Платежи", "rewrap:unowned:/srv/Зарплата"},
		{"rewrap:unowned:/srv/a b", "rewrap:unowned:/srv/a_b"},
		{"rewrap:pay_api", "rewrap:pay:api"},
	}
	for _, p := range pairs {
		if j.keyLabel(p[0]) == j.keyLabel(p[1]) {
			t.Fatalf("%s and %s share label %s", p[0], p[1], j.keyLabel(p[0]))
		}
		if _, err := j.Create(ctx, Content{Key: p[0], Summary: "s", Body: "This ticket is managed by Rewrap (" + p[0] + ").", Priority: 2, Digest: "v2-x"}); err != nil {
			t.Fatal(err)
		}
		if tk, err := j.Find(ctx, p[1]); err != nil || tk != nil {
			t.Fatalf("%s found %s's ticket: %+v %v", p[1], p[0], tk, err)
		}
		if tk, err := j.Find(ctx, p[0]); err != nil || tk == nil {
			t.Fatalf("%s lost its ticket: %v", p[0], err)
		}
	}
	// Plain keys keep the label earlier versions gave them.
	if got := j.keyLabel("rewrap:unowned:host:shadow.corp"); got != "rewrap-unowned_host_shadow.corp" {
		t.Fatalf("plain key label changed: %s", got)
	}
	// A ticket an earlier version opened under the shared old label is
	// found again by the key its description names, and only by that key.
	f.Lock()
	f.Issues = append(f.Issues, &trackertest.Issue{Key: "SEC-99", Labels: []string{"rewrap", "rewrap-unowned__srv_old"},
		Description: map[string]any{"type": "doc", "content": []any{map[string]any{"type": "paragraph", "content": []any{map[string]any{"type": "text", "text": "This ticket is managed by Rewrap (rewrap:unowned:/srv/Old)."}}}}}})
	f.Unlock()
	if tk, _ := j.Find(ctx, "rewrap:unowned:/srv/Old"); tk == nil || tk.Ref != "SEC-99" {
		t.Fatalf("legacy ticket not found: %+v", tk)
	}
	if tk, _ := j.Find(ctx, "rewrap:unowned:/srv/OLD"); tk != nil {
		t.Fatalf("legacy ticket of another key found: %+v", tk)
	}
	if tk, _ := j.Find(ctx, "rewrap:unowned:/srv/Ol"); tk != nil {
		t.Fatalf("legacy ticket of another key found: %+v", tk)
	}
}
