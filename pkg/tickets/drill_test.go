// SPDX-License-Identifier: FSL-1.1-ALv2

package tickets

import (
	"context"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/pkg/agility"
	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/plan"
	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/pkg/tickets/trackertest"
)

func drillReport(t *testing.T, findings ...scan.Finding) (*agility.Report, []plan.System) {
	t.Helper()
	systems := []plan.System{
		{ID: "pay", Name: "Payments", Owner: "pay@example.com", Team: "Payments SRE", Patterns: []string{"/srv/pay/", "host:pay.example.com"}, TargetDate: "2027-02-01"},
		{ID: "arc", Name: "Archive", Owner: "rec@example.com", Patterns: []string{"/srv/arc/"}},
	}
	sc, _ := agility.Builtin("quantum")
	rep, err := agility.Run(slices.Values([]*scan.Result{{Findings: findings}}), &plan.Config{Systems: systems}, sc,
		agility.Options{Now: time.Date(2027, 1, 15, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	return rep, systems
}

func qv(loc, format, a string, migrate string) scan.Finding {
	f := scan.Finding{Location: loc, Format: format, Migrate: migrate, Algorithms: []algo.Info{algo.Classify(a)}}
	return *f.Finalize(scan.Options{SecrecyYears: 10})
}

func TestDrillTickets(t *testing.T) {
	f := &trackertest.Jira{Email: "bot@example.com", Token: "tok", Project: "SEC"}
	srv := httptest.NewServer(f)
	defer srv.Close()
	j := &Jira{BaseURL: srv.URL, Email: "bot@example.com", Token: "tok", Project: "SEC"}
	ctx := context.Background()
	st := State{}

	rep, systems := drillReport(t,
		qv("tls://pay.example.com:443", "TLS endpoint", "X25519", scan.MigrateManual),
		qv("/srv/pay/app/libssl.so", "Cryptographic library", "RSA", scan.MigrateManual),
		qv("/srv/arc/a.gpg", scan.FormatOpenPGP, "RSA-3072", scan.MigrateWithKey),
		qv("/tmp/loose.pem", scan.FormatPrivateKey, "RSA-2048", scan.MigrateManual), // no owner: no ticket
	)
	wanted := DrillWanted(rep, systems, "https://rewrap.example.com/#/drill")
	if len(wanted) != 2 {
		t.Fatalf("want one ticket per system with work, got %d", len(wanted))
	}
	for _, w := range wanted {
		if !strings.HasPrefix(w.Content.Key, "rewrap-drill:quantum:") || w.Content.Digest == "" || !strings.Contains(w.Content.Body, "This is a drill") {
			t.Errorf("ticket %+v", w.Content)
		}
		if w.Content.Key == "rewrap-drill:quantum:pay" && (w.Content.Team != "Payments SRE" || !strings.Contains(w.Content.Body, "upgrade a library")) {
			t.Errorf("payments ticket: %+v", w.Content)
		}
	}

	// A preview changes nothing; the first sync opens two; a second changes nothing.
	acts, err := SyncContents(ctx, j, wanted, st, Options{DryRun: true})
	if err != nil || len(acts) != 2 || len(f.Issues) != 0 {
		t.Fatalf("preview: %v %+v, %d issues", err, acts, len(f.Issues))
	}
	acts, err = SyncContents(ctx, j, wanted, st, Options{})
	if err != nil || len(acts) != 2 || acts[0].Kind != "create" || len(f.Issues) != 2 {
		t.Fatalf("first sync: %v %+v", err, acts)
	}
	writes := f.Writes
	acts, _ = SyncContents(ctx, j, wanted, st, Options{})
	if len(acts) != 0 || f.Writes != writes {
		t.Fatalf("second sync changed something: %+v", acts)
	}
	// Losing the state makes no duplicate: the digest is on the ticket.
	acts, _ = SyncContents(ctx, j, wanted, State{}, Options{})
	if len(acts) != 0 || len(f.Issues) != 2 {
		t.Fatalf("sync without state: %+v, %d issues", acts, len(f.Issues))
	}

	// The archive is fixed: its ticket closes; payments changes: updated.
	rep2, _ := drillReport(t,
		qv("tls://pay.example.com:443", "TLS endpoint", "X25519", scan.MigrateManual),
	)
	acts, err = SyncContents(ctx, j, DrillWanted(rep2, systems, ""), st, Options{})
	kinds := map[string]string{}
	for _, a := range acts {
		kinds[a.Key] = a.Kind
	}
	if err != nil || kinds["rewrap-drill:quantum:pay"] != "update" || kinds["rewrap-drill:quantum:arc"] != "close" {
		t.Fatalf("after the fix: %v %+v", err, acts)
	}
	open := 0
	for _, is := range f.Issues {
		if !is.Done {
			open++
		}
	}
	if open != 1 {
		t.Errorf("%d drill tickets open, want 1", open)
	}
	// The migration plan's tickets are a different stream: a plan key is
	// never touched by drill tickets.
	for _, is := range f.Issues {
		if !strings.Contains(strings.Join(is.Labels, " "), "drill") {
			t.Errorf("issue %s has no drill label: %v", is.Key, is.Labels)
		}
	}
}

func TestSyncContentsLimitsNewTickets(t *testing.T) {
	f := &trackertest.Jira{Email: "bot@example.com", Token: "tok", Project: "SEC"}
	srv := httptest.NewServer(f)
	defer srv.Close()
	j := &Jira{BaseURL: srv.URL, Email: "bot@example.com", Token: "tok", Project: "SEC"}
	var wanted []Wanted
	for _, k := range []string{"a", "b", "c"} {
		wanted = append(wanted, Wanted{Name: k, Work: 1, Content: Content{Key: DrillKeyPrefix + "x:" + k, Summary: k, Body: k, Digest: "v2-" + k}})
	}
	acts, _ := SyncContents(context.Background(), j, wanted, State{}, Options{MaxNew: 2})
	skipped := 0
	for _, a := range acts {
		if a.Kind == "skip" {
			skipped++
		}
	}
	if len(f.Issues) != 2 || skipped != 1 {
		t.Fatalf("%d issues, %d skipped", len(f.Issues), skipped)
	}
}
