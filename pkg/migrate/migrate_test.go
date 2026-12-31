package migrate

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"github.com/miteshpant/rewrap"
	"github.com/miteshpant/rewrap/pkg/kem"
	"github.com/miteshpant/rewrap/pkg/keyring"
	"github.com/miteshpant/rewrap/pkg/policy"
	"github.com/miteshpant/rewrap/pkg/rwp"
	"github.com/miteshpant/rewrap/pkg/store"
)

type fixture struct {
	root   string
	client *rewrap.Client
	st     store.Store
	pgp    *openpgp.Entity
	legacy map[string][]byte // key -> plaintext
}

func setup(t *testing.T) *fixture {
	t.Helper()
	root := t.TempDir()
	kr, _ := keyring.Open(filepath.Join(t.TempDir(), "keyring.json"))
	kr.Generate(kem.NameX25519, "legacy")
	kr.Generate(kem.NameHybrid, "pq")
	c := rewrap.New(kr, policy.Builtin())
	f := &fixture{root: root, client: c, legacy: map[string][]byte{}}

	write := func(key string, b []byte) {
		p := filepath.Join(root, filepath.FromSlash(key))
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, b, 0o644)
	}
	for _, k := range []string{"backups/2019.rwp", "backups/2020.rwp"} {
		pt := bytes.Repeat([]byte(k), 5000)
		ct, err := c.Encrypt(pt, "legacy-x25519")
		if err != nil {
			t.Fatal(err)
		}
		write(k, ct)
		f.legacy[k] = pt
	}
	ok, _ := c.Encrypt([]byte("already fine"), "pq-hybrid")
	write("backups/2025.rwp", ok)

	e, err := openpgp.NewEntity("Ops", "", "ops@example.com", &packet.Config{Algorithm: packet.PubKeyAlgoRSA, RSABits: 2048})
	if err != nil {
		t.Fatal(err)
	}
	f.pgp = e
	var pg bytes.Buffer
	aw, _ := armor.Encode(&pg, "PGP MESSAGE", nil)
	w, _ := openpgp.Encrypt(aw, []*openpgp.Entity{e}, nil, nil, nil)
	w.Write([]byte("legacy pgp archive"))
	w.Close()
	aw.Close()
	write("archive/finance.gpg", pg.Bytes())

	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"}, NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	write("certs/site.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	write("notes.txt", []byte("plain"))

	f.st, _ = store.Open(context.Background(), root)
	return f
}

func read(t *testing.T, f *fixture, key string) []byte {
	b, err := os.ReadFile(filepath.Join(f.root, filepath.FromSlash(key)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDryRunChangesNothing(t *testing.T) {
	f := setup(t)
	before := read(t, f, "backups/2019.rwp")
	rep, err := Run(context.Background(), f.st, f.client, Options{Target: "pq-hybrid", DryRun: true, PGPKeys: openpgp.EntityList{f.pgp}})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Counts[StatusPlanned] != 3 || rep.Counts[StatusDone] != 0 {
		t.Fatalf("counts = %v, want 3 planned (2 rewraps + 1 PGP import)", rep.Counts)
	}
	if !bytes.Equal(before, read(t, f, "backups/2019.rwp")) {
		t.Fatal("dry run modified a file")
	}
	if _, err := os.Stat(filepath.Join(f.root, "archive/finance.gpg.rwp")); err == nil {
		t.Fatal("dry run created a file")
	}
}

func TestMigrateEndToEnd(t *testing.T) {
	f := setup(t)
	journal := filepath.Join(t.TempDir(), "journal.jsonl")
	rep, err := Run(context.Background(), f.st, f.client, Options{Target: "pq-hybrid", PGPKeys: openpgp.EntityList{f.pgp}, Journal: journal})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Counts[StatusDone] != 3 || rep.Counts[StatusFailed] != 0 {
		t.Fatalf("counts = %v items=%+v", rep.Counts, rep.Items)
	}

	for key, pt := range f.legacy {
		ct := read(t, f, key)
		ok, reason, _ := f.client.Compliant(ct, "pq-hybrid")
		if !ok {
			t.Fatalf("%s not compliant after migrate: %s", key, reason)
		}
		got, err := f.client.Decrypt(ct)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("%s: plaintext changed: %v", key, err)
		}
	}

	imported := read(t, f, "archive/finance.gpg.rwp")
	got, err := f.client.Decrypt(imported)
	if err != nil || string(got) != "legacy pgp archive" {
		t.Fatalf("PGP import: %q %v", got, err)
	}
	h, _ := rwp.ReadHeader(bytes.NewReader(imported))
	if h.Meta["imported_from"] != "OpenPGP message" {
		t.Fatalf("import provenance missing: %v", h.Meta)
	}
	if _, err := os.Stat(filepath.Join(f.root, "archive/finance.gpg")); err != nil {
		t.Fatal("original deleted without ReplaceOriginal")
	}

	// A second run finds nothing to do.
	rep2, err := Run(context.Background(), f.st, f.client, Options{Target: "pq-hybrid", PGPKeys: openpgp.EntityList{f.pgp}, Journal: journal})
	if err != nil {
		t.Fatal(err)
	}
	if rep2.Counts[StatusDone] != 0 || rep2.Counts[StatusFailed] != 0 {
		t.Fatalf("second run did work: %v", rep2.Counts)
	}
}

func TestReplaceOriginal(t *testing.T) {
	f := setup(t)
	_, err := Run(context.Background(), f.st, f.client, Options{Target: "pq-hybrid", PGPKeys: openpgp.EntityList{f.pgp}, ReplaceOriginal: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(f.root, "archive/finance.gpg")); !os.IsNotExist(err) {
		t.Fatal("original kept despite ReplaceOriginal")
	}
}

func TestMissingKeyFailsSafely(t *testing.T) {
	f := setup(t)
	// A client whose keyring lacks the legacy key cannot rewrap.
	kr, _ := keyring.Open(filepath.Join(t.TempDir(), "other.json"))
	kr.Generate(kem.NameHybrid, "")
	other := rewrap.New(kr, policy.Builtin())
	before := read(t, f, "backups/2019.rwp")
	rep, err := Run(context.Background(), f.st, other, Options{Target: "pq-hybrid"})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Counts[StatusFailed] != 2 {
		t.Fatalf("counts = %v", rep.Counts)
	}
	if !bytes.Equal(before, read(t, f, "backups/2019.rwp")) {
		t.Fatal("file modified despite failure")
	}
	// PGP without keys is skipped, not failed.
	if rep.Counts[StatusSkipped] == 0 {
		t.Fatal("PGP without key should be skipped")
	}
}

func TestTamperedFileNotRewritten(t *testing.T) {
	f := setup(t)
	p := filepath.Join(f.root, "backups/2019.rwp")
	b, _ := os.ReadFile(p)
	b[len(b)-1] ^= 1 // corrupt the payload: header-only rewrap would not notice without verification
	os.WriteFile(p, b, 0o644)
	rep, _ := Run(context.Background(), f.st, f.client, Options{Target: "pq-hybrid"})
	var item *Item
	for i := range rep.Items {
		if rep.Items[i].Key == "backups/2019.rwp" {
			item = &rep.Items[i]
		}
	}
	if item == nil || item.Status != StatusFailed {
		t.Fatalf("corrupt file item = %+v", item)
	}
	after, _ := os.ReadFile(p)
	if !bytes.Equal(after, b) {
		t.Fatal("corrupt file was rewritten")
	}
}

func TestJournalResume(t *testing.T) {
	f := setup(t)
	journal := filepath.Join(t.TempDir(), "j.jsonl")
	rep, _ := Run(context.Background(), f.st, f.client, Options{Target: "pq-hybrid", Journal: journal})
	if rep.Counts[StatusDone] == 0 {
		t.Fatalf("first run: %+v", rep.Counts)
	}
	rep, _ = Run(context.Background(), f.st, f.client, Options{Target: "pq-hybrid", Journal: journal})
	for _, it := range rep.Items {
		if it.Key == "backups/2019.rwp" && (it.Status != StatusSkipped || it.Reason != "already migrated (journal)") {
			t.Fatalf("journaled, unchanged item reprocessed: %+v", it)
		}
	}
}

// The journal must not vouch for a file that changed after it was migrated
// (for example a backup job wrote it again with legacy cryptography).
func TestJournalDoesNotTrustChangedFiles(t *testing.T) {
	f := setup(t)
	journal := filepath.Join(t.TempDir(), "j.jsonl")
	Run(context.Background(), f.st, f.client, Options{Target: "pq-hybrid", Journal: journal})
	legacy, _ := f.client.Encrypt([]byte("rewritten by a backup job"), "legacy-x25519")
	os.WriteFile(filepath.Join(f.root, "backups/2019.rwp"), legacy, 0o644)
	// Entries from older versions carry no content version: not trusted either.
	jf, _ := os.OpenFile(journal, os.O_APPEND|os.O_WRONLY, 0)
	jf.WriteString(`{"key":"backups/2020.rwp","status":"done"}` + "\n")
	jf.Close()
	rep, _ := Run(context.Background(), f.st, f.client, Options{Target: "pq-hybrid", Journal: journal})
	for _, it := range rep.Items {
		if it.Key == "backups/2019.rwp" && it.Status != StatusDone {
			t.Fatalf("changed file skipped because of the journal: %+v", it)
		}
	}
	h, _ := rwp.ReadHeader(bytes.NewReader(read(t, f, "backups/2019.rwp")))
	if h.Policy != "pq-hybrid" {
		t.Fatalf("file left under %s", h.Policy)
	}
}

func TestUnknownTarget(t *testing.T) {
	f := setup(t)
	if _, err := Run(context.Background(), f.st, f.client, Options{Target: "nope"}); err == nil {
		t.Fatal("unknown target accepted")
	}
}

func TestItemsAreSortedAndExplained(t *testing.T) {
	f := setup(t)
	rep, _ := Run(context.Background(), f.st, f.client, Options{Target: "pq-hybrid", DryRun: true, PGPKeys: openpgp.EntityList{f.pgp}})
	rank := map[string]int{StatusFailed: 0, StatusDone: 1, StatusPlanned: 2, StatusSkipped: 3}
	for i := 1; i < len(rep.Items); i++ {
		a, b := rep.Items[i-1], rep.Items[i]
		if rank[a.Status] > rank[b.Status] || (rank[a.Status] == rank[b.Status] && a.Key > b.Key) {
			t.Fatalf("items not sorted: %v before %v", a, b)
		}
	}
	for _, it := range rep.Items {
		if it.Status == StatusSkipped && it.Reason == "" {
			t.Fatalf("skipped item without reason: %+v", it)
		}
	}
}

// Harvest now, decrypt later: an attacker kept the pre-migration copy and
// later recovers its data key (by breaking the classical recipient). By
// default migration re-encrypts with a fresh data key, so that key must not
// open the upgraded file.
func TestDefaultMigrationRekeys(t *testing.T) {
	f := setup(t)
	old := read(t, f, "backups/2019.rwp")
	rep, err := Run(context.Background(), f.st, f.client, Options{Target: "pq-hybrid"})
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range rep.Items {
		if it.Key == "backups/2019.rwp" && (it.Action != ActionRekey || it.Status != StatusDone) {
			t.Fatalf("item %+v", it)
		}
	}
	upgraded := read(t, f, "backups/2019.rwp")
	_, oldDEK, err := rwp.UnwrapDEK(bytes.NewReader(old), f.client.Identities()...)
	if err != nil {
		t.Fatal(err)
	}
	_, newDEK, err := rwp.UnwrapDEK(bytes.NewReader(upgraded), f.client.Identities()...)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(oldDEK, newDEK) {
		t.Fatal("the upgraded file still uses the pre-migration data key")
	}
	oh, _ := rwp.HeaderLength(old)
	nh, _ := rwp.HeaderLength(upgraded)
	graft := append(append([]byte{}, old[:oh]...), upgraded[nh:]...)
	if _, err := f.client.DecryptStream(io.Discard, bytes.NewReader(graft)); err == nil {
		t.Fatal("the old copy's key decrypts the upgraded payload")
	}
	pt, err := f.client.Decrypt(upgraded)
	if err != nil || !bytes.Equal(pt, f.legacy["backups/2019.rwp"]) {
		t.Fatalf("upgraded content wrong: %v", err)
	}
}

func TestHeaderOnlyIsExplicitAndWarns(t *testing.T) {
	f := setup(t)
	rep, err := Run(context.Background(), f.st, f.client, Options{Target: "pq-hybrid", HeaderOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range rep.Items {
		if it.Key == "backups/2019.rwp" && (it.Action != ActionRewrap || !strings.Contains(it.Reason, "older copies")) {
			t.Fatalf("header-only item must say older copies stay exposed: %+v", it)
		}
	}
}

// racyStore simulates an application writing to a file while it is being
// migrated: the write lands after migration read the file.
type racyStore struct {
	store.Store
	root string
	key  string
	data []byte
}

func (r racyStore) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	rc, err := r.Store.Open(ctx, key)
	if err == nil && key == r.key {
		b, _ := io.ReadAll(rc)
		rc.Close()
		os.WriteFile(filepath.Join(r.root, filepath.FromSlash(key)), r.data, 0o644) // concurrent writer
		return io.NopCloser(bytes.NewReader(b)), nil
	}
	return rc, err
}

func (r racyStore) Version(ctx context.Context, key string) (string, error) {
	return r.Store.(store.Versioned).Version(ctx, key)
}

func (r racyStore) PutIf(ctx context.Context, key string, rd io.Reader, size int64, v string) error {
	return r.Store.(store.Versioned).PutIf(ctx, key, rd, size, v)
}

func TestConcurrentWriteIsNotLost(t *testing.T) {
	f := setup(t)
	newer, _ := f.client.Encrypt([]byte("written by the application during migration"), "legacy-x25519")
	st := racyStore{Store: f.st, root: f.root, key: "backups/2019.rwp", data: newer}
	rep, err := Run(context.Background(), st, f.client, Options{Target: "pq-hybrid"})
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range rep.Items {
		if it.Key == "backups/2019.rwp" && (it.Status != StatusFailed || !strings.Contains(it.Reason, "changed")) {
			t.Fatalf("item %+v", it)
		}
	}
	if got := read(t, f, "backups/2019.rwp"); !bytes.Equal(got, newer) {
		t.Fatal("the application's newer write was overwritten with stale content")
	}
}

func TestHardLinkedFilesAreNotSplit(t *testing.T) {
	f := setup(t)
	orig := read(t, f, "backups/2020.rwp")
	if err := os.Link(filepath.Join(f.root, "backups/2020.rwp"), filepath.Join(t.TempDir(), "other-name.rwp")); err != nil {
		t.Skip(err)
	}
	rep, _ := Run(context.Background(), f.st, f.client, Options{Target: "pq-hybrid"})
	for _, it := range rep.Items {
		if it.Key == "backups/2020.rwp" && (it.Status != StatusFailed || !strings.Contains(it.Reason, "hard link")) {
			t.Fatalf("item %+v", it)
		}
	}
	if !bytes.Equal(read(t, f, "backups/2020.rwp"), orig) {
		t.Fatal("hard-linked file replaced")
	}
}

type versionedBucket struct{ store.Store }

func (versionedBucket) VersioningEnabled(context.Context) (bool, error) { return true, nil }

func TestVersionedBucketWarning(t *testing.T) {
	f := setup(t)
	rep, err := Run(context.Background(), versionedBucket{f.st}, f.client, Options{Target: "pq-hybrid", DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Warnings) == 0 || !strings.Contains(rep.Warnings[0], "previous versions") {
		t.Fatalf("no warning about previous object versions: %+v", rep.Warnings)
	}
}

type tmpWatch struct {
	*store.FS
	tmp  string
	seen *int
}

func (w tmpWatch) PutIf(ctx context.Context, key string, r io.Reader, size int64, v string) error {
	if left, _ := os.ReadDir(w.tmp); len(left) != 0 {
		*w.seen += len(left)
	}
	return w.FS.PutIf(ctx, key, r, size, v)
}

func TestFilesystemMigrationAvoidsTmpdir(t *testing.T) {
	f := setup(t)
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	seen := 0
	st := tmpWatch{FS: f.st.(*store.FS), tmp: tmp, seen: &seen}
	if _, err := Run(context.Background(), st, f.client, Options{Target: "pq-hybrid"}); err != nil {
		t.Fatal(err)
	}
	if seen != 0 {
		t.Fatalf("filesystem migration staged files in $TMPDIR (often RAM-backed): %d", seen)
	}
	filepath.WalkDir(f.root, func(p string, d os.DirEntry, err error) error {
		if strings.HasPrefix(d.Name(), ".rewrap-") {
			t.Errorf("temporary file left behind: %s", p)
		}
		return nil
	})
}

// QA MIG-9: after a key is rotated, files still wrapped to the retired key
// are rekeyed to the active one, not counted as compliant.
func TestRetiredKeyIsNotCompliant(t *testing.T) {
	root := t.TempDir()
	kr, _ := keyring.Open(filepath.Join(t.TempDir(), "keyring.json"))
	old, _ := kr.Generate(kem.NameHybrid, "pq")
	c := rewrap.New(kr, policy.Builtin())
	ct, err := c.Encrypt([]byte("payroll"), "pq-hybrid")
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(root, "f.rwp"), ct, 0o644)
	active, err := kr.Rotate(kem.NameHybrid, "rotated")
	if err != nil {
		t.Fatal(err)
	}
	st, _ := store.Open(context.Background(), root)
	rep, err := Run(context.Background(), st, c, Options{Target: "pq-hybrid"})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Counts[StatusDone] != 1 || !strings.Contains(rep.Items[0].Reason, old.KID) {
		t.Fatalf("counts %v, items %+v", rep.Counts, rep.Items)
	}
	h, err := rwp.ReadHeader(bytes.NewReader(read(t, &fixture{root: root}, "f.rwp")))
	if err != nil || len(h.Recipients) != 1 || h.Recipients[0].KID != active.KID {
		t.Fatalf("recipients %+v, %v", h, err)
	}
	rep, _ = Run(context.Background(), st, c, Options{Target: "pq-hybrid"})
	if rep.Counts[StatusSkipped] != 1 {
		t.Fatalf("second run: %v", rep.Counts)
	}
}

// QA MIG-10: a journal entry stops counting when the target policy is
// redefined or a key is retired.
func TestJournalFollowsPolicyDefinitionAndRetiredKeys(t *testing.T) {
	root := t.TempDir()
	kr, _ := keyring.Open(filepath.Join(t.TempDir(), "keyring.json"))
	kr.Generate(kem.NameX25519, "legacy")
	kr.Generate(kem.NameHybrid, "pq")
	ps := policy.Builtin()
	c := rewrap.New(kr, ps)
	ct, _ := c.Encrypt([]byte("x"), "legacy-x25519")
	os.WriteFile(filepath.Join(root, "a.rwp"), ct, 0o644)
	st, _ := store.Open(context.Background(), root)
	journal := filepath.Join(t.TempDir(), "j.jsonl")
	run := func() string {
		rep, err := Run(context.Background(), st, c, Options{Target: "pq-hybrid", Journal: journal})
		if err != nil || len(rep.Items) != 1 {
			t.Fatalf("%v %+v", err, rep)
		}
		return rep.Items[0].Reason
	}
	run()
	if r := run(); r != "already migrated (journal)" {
		t.Fatalf("unchanged rerun: %q", r)
	}
	kr.Rotate(kem.NameHybrid, "rotated")
	if r := run(); r == "already migrated (journal)" {
		t.Fatal("journal trusted after a key was retired")
	}
	for i := range ps.Policies {
		if ps.Policies[i].Name == "pq-hybrid" {
			ps.Policies[i].Description += " (redefined)"
		}
	}
	if r := run(); r == "already migrated (journal)" {
		t.Fatal("journal trusted after the policy was redefined")
	}
}

// QA MIG-11: a staging file left by an interrupted run is reported, not
// hidden and not migrated; a user's own file named ".rewrap-…" is migrated
// like any other.
func TestLeftoverStagingFilesAreReported(t *testing.T) {
	f := setup(t)
	weak, _ := f.client.Encrypt([]byte("weak copy"), "legacy-x25519")
	os.WriteFile(filepath.Join(f.root, "backups", ".rewrap-957788829"), weak, 0o600)
	os.WriteFile(filepath.Join(f.root, "backups", ".rewrap-settings.rwp"), weak, 0o600)
	rep, err := Run(context.Background(), f.st, f.client, Options{Target: "pq-hybrid", DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	var leftover, user *Item
	for i, it := range rep.Items {
		switch it.Key {
		case "backups/.rewrap-957788829":
			leftover = &rep.Items[i]
		case "backups/.rewrap-settings.rwp":
			user = &rep.Items[i]
		}
	}
	if leftover == nil || leftover.Status != StatusSkipped || !strings.Contains(leftover.Reason, "interrupted") {
		t.Fatalf("leftover staging file not reported: %+v", leftover)
	}
	if user == nil || user.Status != StatusPlanned {
		t.Fatalf("user file named .rewrap-… not migrated: %+v", user)
	}
}

// TR-2: importing OpenPGP files keeps the originals, and the report says so
// (they are still quantum-vulnerable); --replace-original says nothing.
func TestKeptOriginalsAreReported(t *testing.T) {
	f := setup(t)
	rep, err := Run(context.Background(), f.st, f.client, Options{Target: "pq-hybrid", PGPKeys: openpgp.EntityList{f.pgp}})
	if err != nil {
		t.Fatal(err)
	}
	var imported int
	for _, it := range rep.Items {
		if it.Action == ActionImportPGP && it.Status == StatusDone {
			imported++
			if it.Reason != "original kept" {
				t.Fatalf("import note = %q, want it to say the original was kept", it.Reason)
			}
		}
	}
	want := fmt.Sprintf(KeptOriginalsWarning, imported)
	if imported == 0 || !slices.Contains(rep.Warnings, want) {
		t.Fatalf("imported %d, warnings %q: want %q", imported, rep.Warnings, want)
	}
	if !strings.Contains(want, "--replace-original") {
		t.Fatal("the warning must name --replace-original")
	}

	g := setup(t)
	rep, err = Run(context.Background(), g.st, g.client, Options{Target: "pq-hybrid", PGPKeys: openpgp.EntityList{g.pgp}, ReplaceOriginal: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range rep.Warnings {
		if strings.Contains(w, "kept next to") {
			t.Fatalf("--replace-original still warns: %q", w)
		}
	}
}

// TR-12: the in-place warning does not deny decrypting what the migration
// itself just decrypted.
func TestInPlaceWarningWording(t *testing.T) {
	if strings.Contains(InPlaceWarning, "does not decrypt") || !strings.Contains(InPlaceWarning, "only to migrate them") {
		t.Fatalf("warning: %q", InPlaceWarning)
	}
}
