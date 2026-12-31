// SPDX-License-Identifier: FSL-1.1-ALv2

package agility

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/pkg/plan"
	"github.com/miteshpant/rewrap/pkg/scan"
)

var now = time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)

func at(loc string, f scan.Finding) scan.Finding {
	f.Location = loc
	return f
}

func cert(loc, subject, issuer string) scan.Finding {
	f := at(loc, finding(scan.FormatCertificate, "RSA-2048"))
	f.Labels = map[string]string{"subject": subject, "issuer": issuer}
	return f
}

func sample() ([]*scan.Result, *plan.Config) {
	res := &scan.Result{Findings: []scan.Finding{
		at("/srv/finance/backups/2019.tar.gpg", finding(scan.FormatOpenPGP, "RSA-3072")),
		at("/srv/finance/backups/2020.tar.gpg", finding(scan.FormatOpenPGP, "RSA-3072")),
		at("/srv/finance/app/libcrypto.so.1.1", finding("Cryptographic library", "RSA", "ECDH")),
		at("tls://pay.example.com:443", finding("TLS endpoint", "X25519", "AES-256-GCM")),
		cert("/srv/edge/root.pem", "CN=Example Root", "CN=Example Root"),
		cert("/srv/edge/www.pem", "CN=www.example.com", "CN=Example Root"),
		cert("/srv/edge/api.pem", "CN=api.example.com", "CN=Example Root"),
		at("/srv/edge/gw.cdx", scan.Finding{Format: "CBOM component", Labels: map[string]string{"vendor": "acme"}, Algorithms: finding("", "RSA-2048").Algorithms}),
		at("/srv/hsm/slot1", finding(scan.FormatPrivateKey, "ECDSA-P256")),
		cert("/srv/edge/selfsigned.pem", "CN=device-7", "CN=device-7"), // self-signed, issued nothing else: not a CA
		at("/tmp/blob.bin", scan.Finding{Format: "Mystery blob", Algorithms: finding("", "RSA-2048").Algorithms}),
		at("/srv/finance/backups/new.age", finding(scan.FormatAge, "X25519MLKEM768")), // already post-quantum
	}}
	for i := range res.Findings {
		res.Findings[i].Finalize(scan.Options{SecrecyYears: 10})
		if res.Findings[i].Migrate == scan.MigrateManual && res.Findings[i].Format == scan.FormatOpenPGP {
			res.Findings[i].Migrate = scan.MigrateWithKey
		}
	}
	cfg := &plan.Config{
		Organization: "Example Corp",
		Systems: []plan.System{
			{ID: "finance", Name: "Finance", Owner: "fin@example.com", Classification: "restricted", Patterns: []string{"/srv/finance/", "host:pay.example.com"}, TargetDate: "2027-02-01", HVA: "yes"},
			{ID: "edge", Name: "Edge", Owner: "net@example.com", Classification: "internal", Patterns: []string{"/srv/edge/", "/srv/hsm/"}},
		},
		Exceptions: []plan.Exception{{ID: "EX-1", Pattern: "/srv/finance/backups/2019.tar.gpg", Reason: "r", Approver: "a", Expires: "2027-06-30"}},
		Vendors:    []plan.Vendor{{ID: "acme", Name: "Acme", Status: "planned", DueDate: "2027-03-16"}},
	}
	return []*scan.Result{res}, cfg
}

func run(t *testing.T, id string, o Options) *Report {
	t.Helper()
	results, cfg := sample()
	sc, _ := Builtin(id)
	if o.Now.IsZero() {
		o.Now = now
	}
	r, err := Run(slices.Values(results), cfg, sc, o)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func item(r *Report, system string, p Path, ca bool) *Item {
	for i := range r.Items {
		if r.Items[i].System == system && r.Items[i].Path == p && r.Items[i].CA == ca {
			return &r.Items[i]
		}
	}
	return nil
}

func TestQuantumDrill(t *testing.T) {
	r := run(t, "quantum", Options{})
	if r.Scanned != 12 || r.Affected != 11 {
		t.Fatalf("scanned %d, affected %d; want 12 and 11 (the post-quantum file is not affected)", r.Scanned, r.Affected)
	}
	if r.Unassigned != 1 || r.Excepted != 1 {
		t.Errorf("unassigned %d, excepted %d", r.Unassigned, r.Excepted)
	}
	reenc := item(r, "finance", Reencrypt, false)
	if reenc == nil || reenc.Findings != 2 || reenc.Stage != 4 {
		t.Fatalf("finance re-encryption: %+v", reenc)
	}
	lib := item(r, "finance", Library, false)
	if lib == nil || lib.Stage != 1 || lib.End != lib.Effort {
		t.Fatalf("finance library: %+v", lib)
	}
	if reenc.Start[1] < lib.End[1] {
		t.Errorf("stored data starts at %v, before the library is done at %v", reenc.Start, lib.End)
	}
	// The root CA is split out and reissued first.
	ca, leaves := item(r, "edge", Reissue, true), item(r, "edge", Reissue, false)
	if ca == nil || ca.Findings != 1 || ca.Stage != 2 {
		t.Fatalf("CA item: %+v", ca)
	}
	if leaves == nil || leaves.Findings != 4 || leaves.Start[1] < ca.End[1]-ca.Start[1] {
		t.Fatalf("leaf certificates and key: %+v", leaves)
	}
	// The supplier committed to a date 60 days out: their item waits for it.
	v := item(r, "edge", Vendor, false)
	if v == nil || v.Unknown || v.Effort[0] < 60 || !strings.Contains(v.Why, "2027-03-16") {
		t.Fatalf("vendor item: %+v", v)
	}
	// Waiting for the vendor holds up only the vendor's product.
	if leaves.End[1] >= v.End[1] || leaves.Start[1] >= v.End[1] {
		t.Errorf("certificates wait for the vendor: %v vs %v", leaves.End, v.End)
	}
	if len(ca.Examples) != 1 || ca.Examples[0] != "/srv/edge/root.pem" || slices.Contains(leaves.Examples, "/srv/edge/root.pem") {
		t.Errorf("examples: CA %v, leaves %v", ca.Examples, leaves.Examples)
	}
	u := item(r, "", Unknown, false)
	if u == nil || !u.Unknown || r.Unknown != 1 {
		t.Fatalf("unknown item: %+v, unknown findings %d", u, r.Unknown)
	}
	if r.Score <= 0 || r.Score >= 100 {
		t.Errorf("score %d: some work fits in 30 days, some does not", r.Score)
	}
	if r.Median <= 0 || r.P90 < r.Median || r.Slowest < r.P90 {
		t.Errorf("median %g, p90 %g, slowest %g", r.Median, r.P90, r.Slowest)
	}
	if r.CriticalSystem != "edge" || len(r.Critical) == 0 || r.Critical[0].Stage != 1 {
		t.Errorf("critical path %s %+v", r.CriticalSystem, r.Critical)
	}
	var fin SystemResult
	for _, s := range r.Systems {
		if s.ID == "finance" {
			fin = s
		}
	}
	if !fin.Late || fin.TargetDate != "2027-02-01" {
		t.Errorf("finance cannot finish by its target date: %+v", fin)
	}
}

func TestDrillIsDeterministic(t *testing.T) {
	a, _ := json.Marshal(run(t, "quantum", Options{}))
	for i := 0; i < 5; i++ {
		if b, _ := json.Marshal(run(t, "quantum", Options{})); !bytes.Equal(a, b) {
			t.Fatal("two runs on the same input differ")
		}
	}
}

func TestSettings(t *testing.T) {
	s, err := ParseSettings([]byte(`{"window_days":120,"effort":{"library":[1,2]},
	  "overrides":[{"pattern":"/srv/hsm/","path":"hardware","reason":"keys in the HSM"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	r := run(t, "quantum", Options{Settings: s})
	if r.WindowDays != 120 {
		t.Errorf("window %d", r.WindowDays)
	}
	if lib := item(r, "finance", Library, false); lib.Effort != [2]float64{1, 2} {
		t.Errorf("library effort %v, want the setting", lib.Effort)
	}
	hw := item(r, "edge", Hardware, false)
	if hw == nil || !strings.HasPrefix(hw.Why, "keys in the HSM") || hw.Stage != 1 {
		t.Errorf("HSM override: %+v", hw)
	}
	base := run(t, "quantum", Options{})
	if r.Score <= base.Score {
		t.Errorf("a longer window should not lower the score: %d vs %d", r.Score, base.Score)
	}
	for name, bad := range map[string]string{
		"window":   `{"window_days":-1}`,
		"effort":   `{"effort":{"code":[5,1]}}`,
		"path":     `{"effort":{"magic":[1,2]}}`,
		"override": `{"overrides":[{"pattern":"","path":"code"}]}`,
		"field":    `{"colour":"red"}`,
	} {
		if _, err := ParseSettings([]byte(bad)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestHighValueScope(t *testing.T) {
	r := run(t, "federal-2030", Options{})
	for _, it := range r.Items {
		if it.System != "finance" {
			t.Errorf("only the high-value system is in scope, got %s", it.System)
		}
		if it.Deadline == "" {
			t.Errorf("%s has no deadline", itemName(it))
		}
	}
	if r.OutOfScope == 0 {
		t.Error("findings outside high-value systems should be counted as out of scope")
	}
	// With no system marked high value, every system is included and the
	// report says so.
	results, cfg := sample()
	for i := range cfg.Systems {
		cfg.Systems[i].HVA = ""
	}
	sc, _ := Builtin("federal-2030")
	r2, _ := Run(slices.Values(results), cfg, sc, Options{Now: now})
	if r2.OutOfScope != 0 || !strings.Contains(strings.Join(r2.Notes, " "), "none is marked") {
		t.Errorf("fallback without high-value systems: out of scope %d, notes %v", r2.OutOfScope, r2.Notes)
	}
}

func TestNothingAffected(t *testing.T) {
	r := run(t, "library-flaw", Options{Params: map[string]string{"library": "no-such-lib"}})
	if r.Affected != 0 || r.Score != 100 || len(r.Items) != 0 {
		t.Errorf("%+v", r)
	}
	var b bytes.Buffer
	if err := r.WriteText(&b); err != nil || !strings.Contains(b.String(), "100/100") {
		t.Errorf("text: %v %s", err, b.String())
	}
}

func TestNoPlanningFile(t *testing.T) {
	results, _ := sample()
	sc, _ := Builtin("quantum")
	r, err := Run(slices.Values(results), nil, sc, Options{Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if r.Unassigned != r.Affected || !strings.Contains(strings.Join(r.Notes, " "), "No planning file") {
		t.Errorf("unassigned %d of %d; notes %v", r.Unassigned, r.Affected, r.Notes)
	}
}

func TestOutputs(t *testing.T) {
	r := run(t, "quantum", Options{})
	var txt, h, c bytes.Buffer
	if err := r.WriteText(&txt); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Agility score:", "Critical path (Edge)", "Finance", "certificate authorities"} {
		if !strings.Contains(txt.String(), want) {
			t.Errorf("text lacks %q:\n%s", want, txt.String())
		}
	}
	if err := r.WriteHTML(&h); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.String(), "<title>Crypto-agility drill: A quantum computer") || !strings.Contains(h.String(), "Example Corp") {
		t.Error("HTML lacks its title or organization")
	}
	if err := r.WriteCSV(&c); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&c).ReadAll()
	if err != nil || len(rows) != len(r.Items)+1 {
		t.Errorf("CSV: %d rows, %v", len(rows), err)
	}
}

func TestAnnotate(t *testing.T) {
	r := run(t, "quantum", Options{Annotate: true})
	n := 0
	for _, res := range r.Annotated {
		for _, f := range res.Findings {
			n++
			if f.Labels["drill:scenario"] != "quantum" || f.Labels["drill:switch_path"] == "" || f.Labels["drill:done_by_days"] == "" {
				t.Errorf("%s: labels %v", f.Location, f.Labels)
			}
			if f.Location == "/srv/edge/root.pem" && f.Labels["drill:stage"] != "2" {
				t.Errorf("the root CA is stage 2, got %s", f.Labels["drill:stage"])
			}
		}
	}
	if n != r.Affected {
		t.Errorf("annotated %d of %d affected findings", n, r.Affected)
	}
	results, _ := sample()
	for _, f := range results[0].Findings {
		if f.Labels["drill:scenario"] != "" {
			t.Fatal("annotating changed the caller's findings")
		}
	}
	if plain := run(t, "quantum", Options{}); plain.Annotated != nil {
		t.Error("findings kept without Annotate")
	}
}

func TestReportWording(t *testing.T) {
	r := run(t, "quantum", Options{})
	notes := strings.Join(r.Notes, " ")
	for _, name := range StageNames {
		if strings.Count(notes, name) > 1 {
			t.Errorf("the notes name %q twice: %s", name, notes)
		}
	}
	var h bytes.Buffer
	r.WriteHTML(&h)
	if strings.Contains(h.String(), "(1 findings)") {
		t.Error("HTML says \"1 findings\"")
	}
}

// The drill says what rewrap fix takes on, and --with-fix shows the time
// with its rules doing the configuration and dependency changes.
func TestDrillWithFix(t *testing.T) {
	results, cfg := sample()
	extra := []scan.Finding{
		at("/srv/edge/nginx.conf", finding(scan.FormatTLSConfig, "ECDH-P256")),
		at("/srv/edge/haproxy.cfg", finding(scan.FormatTLSConfig, "X25519")),
		at("/srv/finance/app/go.mod", finding(scan.FormatManifest, "X25519")),
	}
	code := at("/srv/finance/app/wrap.go", finding(scan.FormatCode, "RSA-2048"))
	code.Labels = map[string]string{"language": "go"}
	extra = append(extra, code)
	for i := range extra {
		extra[i].Finalize(scan.Options{SecrecyYears: 10})
	}
	results[0].Findings = append(results[0].Findings, extra...)
	sc, _ := Builtin("quantum")
	plain, err := Run(slices.Values(results), cfg, sc, Options{Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if plain.Fix.Rules < 2 || plain.Fix.Model != 1 || plain.Fix.Runbook == 0 {
		t.Fatalf("fix cover: %+v", plain.Fix)
	}
	if !strings.Contains(strings.Join(plain.Notes, " "), "--with-fix") {
		t.Errorf("notes: %v", plain.Notes)
	}
	with, _ := Run(slices.Values(results), cfg, sc, Options{Now: now, WithFix: true})
	edge := func(r *Report) *Item { return item(r, "edge", Config, false) }
	if p, w := edge(plain), edge(with); p == nil || w == nil || w.Effort != fixEffort || p.Effort == fixEffort || !strings.Contains(w.Why, "rewrap fix") {
		t.Fatalf("edge config: plain %+v with %+v", p, w)
	}
	if with.Slowest > plain.Slowest || !with.WithFix {
		t.Errorf("with fix the slowest path got longer: %v > %v", with.Slowest, plain.Slowest)
	}
	// Code is never assumed done: a model's change is reviewed like any other.
	for _, r := range []*Report{plain, with} {
		if c := item(r, "finance", Code, false); c != nil && c.Effort == fixEffort {
			t.Error("code work was assumed done by rewrap fix")
		}
	}
}

// The score cannot be raised by splitting the same findings into more
// systems held by the same owner or team: one team does them in turn.
func TestScoreNotGamedBySplitting(t *testing.T) {
	var fs []scan.Finding
	for i := 0; i < 64; i++ {
		fs = append(fs, at(fmt.Sprintf("/srv/app/part%02d/nginx.conf", i), finding(scan.FormatTLSConfig, "X25519", "ECDH-P256")))
	}
	res := &scan.Result{Findings: fs}
	for i := range res.Findings {
		res.Findings[i].Finalize(scan.Options{SecrecyYears: 10})
	}
	sc, _ := Builtin("quantum")
	one := &plan.Config{Systems: []plan.System{{ID: "app", Owner: "web@example.com", Patterns: []string{"/srv/app/"}}}}
	split := &plan.Config{}
	for i := 0; i < 64; i++ {
		split.Systems = append(split.Systems, plan.System{ID: fmt.Sprintf("app%02d", i), Owner: "web@example.com", Patterns: []string{fmt.Sprintf("/srv/app/part%02d/", i)}})
	}
	a, err := Run(slices.Values([]*scan.Result{res}), one, sc, Options{Now: now})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Run(slices.Values([]*scan.Result{res}), split, sc, Options{Now: now})
	if b.Score > a.Score {
		t.Fatalf("splitting one owner's system into 64 raised the score from %d to %d", a.Score, b.Score)
	}
	// One team field shared by different owners is one team too.
	for i := range split.Systems {
		split.Systems[i].Owner = fmt.Sprintf("dev%d@example.com", i)
		split.Systems[i].Team = "web"
	}
	c, _ := Run(slices.Values([]*scan.Result{res}), split, sc, Options{Now: now})
	if c.Score > a.Score {
		t.Fatalf("64 owners in one team raised the score from %d to %d", a.Score, c.Score)
	}
	t.Logf("one system %d, split %d, split by owners in one team %d", a.Score, b.Score, c.Score)
}

// TR-5: work no system claims has nobody to do it, so it never counts as
// switchable: with no planning file the score is 0, not 100, and the
// summary says why and does not call the slowest work a system.
func TestUnassignedWorkDoesNotCount(t *testing.T) {
	results, _ := sample()
	sc, _ := Builtin("quantum")
	r, err := Run(slices.Values(results), nil, sc, Options{Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if r.Affected == 0 || r.Unassigned != r.Affected || r.Score != 0 {
		t.Fatalf("affected %d, unassigned %d, score %d; want every affected finding unassigned and score 0", r.Affected, r.Unassigned, r.Score)
	}
	h := strings.Join(r.Headline(), "\n")
	if !strings.Contains(h, "nobody owns that work") || strings.Contains(h, "slowest system") {
		t.Fatalf("headline:\n%s", h)
	}
	// With the planning file, assigned work counts again.
	if a := run(t, "quantum", Options{}); a.Score == 0 {
		t.Fatalf("score %d with the planning file", a.Score)
	}
}
