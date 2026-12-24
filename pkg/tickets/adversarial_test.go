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
	defer f.Unlock()
	if f.Records[0]["active"] != "true" {
		t.Fatalf("victim incident changed: %v", f.Records[0])
	}
	if _, err := s.Find(ctx, "rewrap:a\nb"); err == nil {
		t.Fatal("a key with a line break was sent")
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
