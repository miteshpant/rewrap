// SPDX-License-Identifier: FSL-1.1-ALv2

package rehearsal

import (
	"context"
	"crypto/tls"
	"errors"
	"github.com/miteshpant/rewrap/pkg/netscan"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/pkg/agility"
	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/migrate"
	"github.com/miteshpant/rewrap/pkg/plan"
	"github.com/miteshpant/rewrap/pkg/scan"
)

func tlsServer(t *testing.T, groups ...tls.CurveID) string {
	t.Helper()
	s := httptest.NewUnstartedServer(http.NotFoundHandler())
	s.TLS = &tls.Config{CurvePreferences: groups}
	s.StartTLS()
	t.Cleanup(s.Close)
	return "tls://" + strings.TrimPrefix(s.URL, "https://")
}

func f(loc, format, a, migrate string) scan.Finding {
	x := scan.Finding{Location: loc, Format: format, Migrate: migrate, Algorithms: []algo.Info{algo.Classify(a)}}
	return *x.Finalize(scan.Options{SecrecyYears: 10})
}

func drill(t *testing.T, findings ...scan.Finding) *agility.Report {
	t.Helper()
	sc, _ := agility.Builtin("quantum")
	rep, err := agility.Run(slices.Values([]*scan.Result{{Findings: findings}}), &plan.Config{}, sc, agility.Options{Annotate: true, Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestRehearsal(t *testing.T) {
	staging := t.TempDir()
	prod := t.TempDir()
	for _, p := range []string{filepath.Join(staging, "a.gpg"), filepath.Join(staging, "b.gpg"), filepath.Join(prod, "c.gpg")} {
		os.WriteFile(p, []byte("pretend archive "+p), 0o600)
	}
	pq := tlsServer(t) // Go's default offers X25519MLKEM768
	classical := tlsServer(t, tls.X25519, tls.CurveP256)
	rep := drill(t,
		f(filepath.Join(staging, "a.gpg"), scan.FormatOpenPGP, "RSA-3072", scan.MigrateWithKey),
		f(filepath.Join(staging, "b.gpg"), scan.FormatOpenPGP, "RSA-3072", scan.MigrateWithKey),
		f(filepath.Join(prod, "c.gpg"), scan.FormatOpenPGP, "RSA-3072", scan.MigrateWithKey),
		f(pq, "TLS endpoint", "X25519", scan.MigrateManual),
		f(classical, "TLS endpoint", "X25519", scan.MigrateManual),
		f("tls://127.0.0.1:1", "TLS endpoint", "X25519", scan.MigrateManual),
		f(filepath.Join(staging, "site.crt"), scan.FormatCertificate, "RSA-2048", scan.MigrateManual),
	)
	var sandboxSeen string
	mig := func(ctx context.Context, dir string) (*migrate.Report, error) {
		sandboxSeen = dir
		var r migrate.Report
		entries, _ := filepath.Glob(filepath.Join(dir, "*", "*"))
		for _, e := range entries {
			st := migrate.StatusDone
			if strings.HasSuffix(e, "b.gpg") {
				st = migrate.StatusFailed
			}
			os.WriteFile(e, []byte("migrated"), 0o600) // the sandbox copy may change; the original must not
			r.Items = append(r.Items, migrate.Item{Key: e, Location: e, Status: st, Action: migrate.ActionImportPGP, Reason: "no key for this recipient"})
		}
		return &r, nil
	}
	got, err := Run(context.Background(), rep, Options{
		Staging: []string{staging + "/", "host:127.0.0.1"},
		Migrate: mig,
	})
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]Result{}
	for _, r := range got.Results {
		by[r.Location] = r
	}
	check := func(loc, want string) {
		t.Helper()
		if by[loc].Outcome != want {
			t.Errorf("%s: %s (%s), want %s", loc, by[loc].Outcome, by[loc].Detail, want)
		}
	}
	check(filepath.Join(staging, "a.gpg"), Pass)
	check(filepath.Join(staging, "b.gpg"), Break)
	check(filepath.Join(prod, "c.gpg"), OutsideStaging)
	check(pq, Pass)
	check(classical, Break)
	check("tls://127.0.0.1:1", Unreachable)
	check(filepath.Join(staging, "site.crt"), NotRehearsed)
	if !strings.Contains(by[pq].Detail, "X25519MLKEM768") {
		t.Errorf("the post-quantum server's group: %s", by[pq].Detail)
	}
	if !got.OriginalsUnchanged || !got.SandboxRemoved {
		t.Errorf("originals unchanged %v, sandbox removed %v", got.OriginalsUnchanged, got.SandboxRemoved)
	}
	if _, err := os.Stat(sandboxSeen); !os.IsNotExist(err) {
		t.Errorf("sandbox %s still exists", sandboxSeen)
	}
	if b, _ := os.ReadFile(filepath.Join(staging, "a.gpg")); !strings.HasPrefix(string(b), "pretend archive") {
		t.Error("an original was changed")
	}
	if got.DataFiles != 2 || got.Counts[Pass] != 2 || got.Counts[Break] != 2 || got.LiveScore != 40 {
		t.Errorf("files %d, counts %v, live score %d", got.DataFiles, got.Counts, got.LiveScore)
	}
}

func TestStagingIsRequired(t *testing.T) {
	rep := drill(t, f("/data/a.gpg", scan.FormatOpenPGP, "RSA-3072", scan.MigrateWithKey))
	for _, bad := range [][]string{nil, {"/"}, {"*"}, {""}, {"host:*"}} {
		if _, err := Run(context.Background(), rep, Options{Staging: bad}); err == nil {
			t.Errorf("staging %q accepted", bad)
		}
	}
}

func TestMigrationFailure(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.gpg")
	os.WriteFile(p, []byte("x"), 0o600)
	rep := drill(t, f(p, scan.FormatOpenPGP, "RSA-3072", scan.MigrateWithKey))
	got, err := Run(context.Background(), rep, Options{Staging: []string{dir + "/"},
		Migrate: func(context.Context, string) (*migrate.Report, error) { return nil, errors.New("no keyring") }})
	if err != nil || got.Results[0].Outcome != Break || !strings.Contains(got.Results[0].Detail, "no keyring") || !got.SandboxRemoved {
		t.Fatalf("%v %+v", err, got)
	}
}

func TestNoKeysMeansNotRehearsed(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.gpg")
	os.WriteFile(p, []byte("x"), 0o600)
	rep := drill(t, f(p, scan.FormatOpenPGP, "RSA-3072", scan.MigrateWithKey))
	got, _ := Run(context.Background(), rep, Options{Staging: []string{dir + "/"}})
	if got.Results[0].Outcome != NotRehearsed || !strings.Contains(got.Results[0].Detail, "keys") {
		t.Fatalf("%+v", got.Results[0])
	}
}

// Rehearsing NIST's 2027 cutoff offers only post-quantum groups, as the
// quantum scenario does: without the small curves, a classical-only
// server has nothing left to agree on.
func TestOfferForNIST2027(t *testing.T) {
	if got := OfferFor("nist-2027"); got != netscan.OfferPostQuantumOnly {
		t.Fatalf("OfferFor(nist-2027) = %q", got)
	}
}
