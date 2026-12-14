package migrate

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/miteshpant/rewrap"
	"github.com/miteshpant/rewrap/pkg/agex"
	"github.com/miteshpant/rewrap/pkg/keyring"
	"github.com/miteshpant/rewrap/pkg/policy"
	"github.com/miteshpant/rewrap/pkg/store"
)

type ageFixture struct {
	root      string
	st        store.Store
	client    *rewrap.Client
	old       *age.X25519Identity
	pq        *age.HybridIdentity
	originals map[string][]byte
}

func setupAge(t *testing.T) *ageFixture {
	t.Helper()
	old, _ := age.GenerateX25519Identity()
	pq, _ := agex.GenerateIdentity()
	root := t.TempDir()
	f := &ageFixture{root: root, old: old, pq: pq, originals: map[string][]byte{}}
	for key, armored := range map[string]bool{"backups/db.sql.age": false, "backups/keys.txt.age": true} {
		var buf bytes.Buffer
		if err := agex.Encrypt(&buf, strings.NewReader("contents of "+key), []age.Recipient{old.Recipient()}, armored); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(root, filepath.FromSlash(key))
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, buf.Bytes(), 0o644)
		f.originals[key] = buf.Bytes()
	}
	f.st, _ = store.Open(context.Background(), root)
	kr, _ := keyring.Open(filepath.Join(t.TempDir(), "k.json"))
	f.client = rewrap.New(kr, policy.Builtin())
	return f
}

func (f *ageFixture) opts() Options {
	return Options{Target: "age-pq", AgeIdentities: []age.Identity{f.old, f.pq}, AgeRecipients: []age.Recipient{f.pq.Recipient()}}
}

func ageRead(t *testing.T, data []byte, ids ...age.Identity) (string, error) {
	r, err := agex.Decrypt(bytes.NewReader(data), ids)
	if err != nil {
		return "", err
	}
	b, err := io.ReadAll(r)
	return string(b), err
}

func TestAgeUpgradeInPlace(t *testing.T) {
	f := setupAge(t)
	rep, err := Run(context.Background(), f.st, f.client, f.opts())
	if err != nil || rep.Counts[StatusDone] != 2 {
		t.Fatalf("counts %v err %v items %+v", rep.Counts, err, rep.Items)
	}
	for key := range f.originals {
		after, _ := os.ReadFile(filepath.Join(f.root, filepath.FromSlash(key)))
		if !agex.IsPostQuantum(after) {
			t.Errorf("%s not post-quantum", key)
		}
		if got, err := ageRead(t, after, f.pq); err != nil || got != "contents of "+key {
			t.Errorf("%s: %q %v", key, got, err)
		}
		if _, err := ageRead(t, after, f.old); err == nil {
			t.Errorf("%s: old key still opens it", key)
		}
		if agex.IsArmored(after) != agex.IsArmored(f.originals[key]) {
			t.Errorf("%s: armor changed", key)
		}
	}
	if rep2, _ := Run(context.Background(), f.st, f.client, f.opts()); rep2.Counts[StatusDone] != 0 || rep2.Counts[StatusSkipped] != 2 {
		t.Fatalf("second run %v", rep2.Counts)
	}
}

func TestAgeSafety(t *testing.T) {
	f := setupAge(t)
	o := f.opts()
	o.AgeIdentities = []age.Identity{f.old} // cannot verify the result
	rep, _ := Run(context.Background(), f.st, f.client, o)
	if rep.Counts[StatusFailed] != 2 {
		t.Fatalf("counts %v", rep.Counts)
	}
	for key, before := range f.originals {
		if after, _ := os.ReadFile(filepath.Join(f.root, filepath.FromSlash(key))); !bytes.Equal(after, before) {
			t.Fatalf("%s replaced without verification", key)
		}
	}
	o = f.opts()
	o.KeepOriginal = true
	rep, _ = Run(context.Background(), f.st, f.client, o)
	if rep.Counts[StatusDone] != 2 {
		t.Fatalf("keep original %v", rep.Counts)
	}
	if _, err := os.Stat(filepath.Join(f.root, "backups/db.sql.pq.age")); err != nil {
		t.Fatal("no .pq.age copy")
	}
	o = f.opts()
	o.AgeRecipients = nil
	if _, err := Run(context.Background(), f.st, f.client, o); err == nil || !strings.Contains(err.Error(), "--age-recipient") {
		t.Fatalf("missing recipient: %v", err)
	}
}

// An upgrade that would drop a recipient (here, an escrow key) is refused
// unless asked for; the file stays as it was.
func TestUpgradeKeepsEveryRecipient(t *testing.T) {
	f := setupAge(t)
	escrow, _ := age.GenerateX25519Identity()
	var buf bytes.Buffer
	agex.Encrypt(&buf, strings.NewReader("payroll"), []age.Recipient{f.old.Recipient(), escrow.Recipient()}, false)
	p := filepath.Join(f.root, "backups", "two.age")
	os.WriteFile(p, buf.Bytes(), 0o644)
	if n := agex.RecipientCount(buf.Bytes()); n != 2 {
		t.Fatalf("counted %d recipients", n)
	}
	rep, _ := Run(context.Background(), f.st, f.client, f.opts())
	var it Item
	for _, x := range rep.Items {
		if x.Key == "backups/two.age" {
			it = x
		}
	}
	if it.Status != StatusFailed || !strings.Contains(it.Reason, "2 recipients") {
		t.Fatalf("two-recipient file: %+v", it)
	}
	if after, _ := os.ReadFile(p); !bytes.Equal(after, buf.Bytes()) {
		t.Fatal("the file changed though the upgrade was refused")
	}
	o := f.opts()
	o.AllowFewerRecipients = true
	rep, _ = Run(context.Background(), f.st, f.client, o)
	for _, x := range rep.Items {
		if x.Key == "backups/two.age" && x.Status != StatusDone {
			t.Fatalf("with --allow-fewer-recipients: %+v", x)
		}
	}
}

// QA finding MIG-3: the same key named twice must not make up for a
// recipient that is not carried over, and a file that gains recipients is
// reported, not widened silently.
func TestRecipientsAreNotDoubledOrWidenedSilently(t *testing.T) {
	f := setupAge(t)
	o := f.opts()
	o.AgeRecipients = append(o.AgeRecipients, o.AgeRecipients[0])
	if _, err := Run(context.Background(), f.st, f.client, o); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Fatalf("the same recipient twice was accepted: %v", err)
	}

	second, _ := age.GenerateHybridIdentity()
	o = f.opts()
	o.AgeRecipients = append(o.AgeRecipients, second.Recipient())
	o.AllowFewerRecipients = false
	rep, err := Run(context.Background(), f.st, f.client, o)
	if err != nil {
		t.Fatal(err)
	}
	var widened int
	for _, it := range rep.Items {
		if it.Status == StatusDone && strings.Contains(it.Reason, "now readable by 2 keys, the original by 1") {
			widened++
		}
	}
	if widened == 0 {
		t.Fatalf("no file reported as gaining a recipient: %+v", rep.Items)
	}
}
