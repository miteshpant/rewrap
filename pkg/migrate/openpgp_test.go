package migrate

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"github.com/miteshpant/rewrap"
	"github.com/miteshpant/rewrap/pkg/keyring"
	"github.com/miteshpant/rewrap/pkg/pgp"
	"github.com/miteshpant/rewrap/pkg/policy"
	"github.com/miteshpant/rewrap/pkg/store"
)

type pgpFixture struct {
	root      string
	st        store.Store
	client    *rewrap.Client
	old       *openpgp.Entity
	pqPriv    openpgp.EntityList
	pqPub     openpgp.EntityList
	originals map[string][]byte // key -> file bytes before migration
}

func legacyMessage(t *testing.T, to *openpgp.Entity, body string, armored bool, signer *openpgp.Entity) []byte {
	t.Helper()
	var buf bytes.Buffer
	var w io.Writer = &buf
	var aw io.WriteCloser
	if armored {
		aw, _ = armor.Encode(&buf, "PGP MESSAGE", nil)
		w = aw
	}
	pw, err := openpgp.Encrypt(w, []*openpgp.Entity{to}, signer, &openpgp.FileHints{IsBinary: true, FileName: "records.tar"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(pw, body)
	pw.Close()
	if aw != nil {
		aw.Close()
	}
	return buf.Bytes()
}

func setupPGP(t *testing.T) *pgpFixture {
	t.Helper()
	old, err := openpgp.NewEntity("Archive 2018", "", "archive@example.com", &packet.Config{Algorithm: packet.PubKeyAlgoRSA, RSABits: 2048})
	if err != nil {
		t.Fatal(err)
	}
	k, err := pgp.GenerateKey("Archive PQ", "archive@example.com")
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := pgp.ReadKeyRing(bytes.NewReader(k.PrivateArmored), "")
	pub, _ := pgp.ReadKeyRing(bytes.NewReader(k.PublicArmored), "")
	root := t.TempDir()
	f := &pgpFixture{root: root, old: old, pqPriv: priv, pqPub: pub, originals: map[string][]byte{}}
	write := func(key string, b []byte) {
		p := filepath.Join(root, filepath.FromSlash(key))
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, b, 0o644)
		f.originals[key] = b
	}
	write("archive/finance-2018.tar.gpg", legacyMessage(t, old, "finance records", false, nil))
	write("archive/hr-2017.tar.asc", legacyMessage(t, old, "hr records", true, nil))
	write("archive/signed-2016.tar.gpg", legacyMessage(t, old, "signed records", false, old))
	f.st, _ = store.Open(context.Background(), root)
	kr, _ := keyring.Open(filepath.Join(t.TempDir(), "k.json"))
	f.client = rewrap.New(kr, policy.Builtin())
	return f
}

func (f *pgpFixture) read(t *testing.T, key string) []byte {
	b, err := os.ReadFile(filepath.Join(f.root, filepath.FromSlash(key)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (f *pgpFixture) opts() Options {
	keys := append(openpgp.EntityList{f.old}, f.pqPriv...)
	return Options{Target: "openpgp-pq", PGPKeys: keys, PGPRecipients: f.pqPub}
}

func decryptWith(t *testing.T, data []byte, keys openpgp.EntityList) (string, error) {
	t.Helper()
	md, err := pgp.Decrypt(bytes.NewReader(data), keys)
	if err != nil {
		return "", err
	}
	b, err := io.ReadAll(md.UnverifiedBody)
	return string(b), err
}

func TestOpenPGPUpgradeInPlace(t *testing.T) {
	f := setupPGP(t)
	rep, err := Run(context.Background(), f.st, f.client, f.opts())
	if err != nil {
		t.Fatal(err)
	}
	if rep.Counts[StatusDone] != 3 || rep.Counts[StatusFailed] != 0 {
		t.Fatalf("counts %v items %+v", rep.Counts, rep.Items)
	}
	want := map[string]string{"archive/finance-2018.tar.gpg": "finance records", "archive/hr-2017.tar.asc": "hr records", "archive/signed-2016.tar.gpg": "signed records"}
	for key, body := range want {
		after := f.read(t, key)
		if !pgp.MessageIsPostQuantum(after) {
			t.Errorf("%s is not post-quantum after migration", key)
		}
		got, err := decryptWith(t, after, f.pqPriv)
		if err != nil || got != body {
			t.Errorf("%s: new key cannot read it: %q %v", key, got, err)
		}
		if _, err := decryptWith(t, after, openpgp.EntityList{f.old}); err == nil {
			t.Errorf("%s: the old RSA key can still read it", key)
		}
		wasArmored := bytes.HasPrefix(f.originals[key], []byte("-----BEGIN"))
		if bytes.HasPrefix(after, []byte("-----BEGIN")) != wasArmored {
			t.Errorf("%s: armor changed", key)
		}
	}
	// The original file name inside the message is kept.
	md, _ := pgp.Decrypt(bytes.NewReader(f.read(t, "archive/finance-2018.tar.gpg")), f.pqPriv)
	io.ReadAll(md.UnverifiedBody)
	if md.LiteralData.FileName != "records.tar" {
		t.Errorf("file name inside the message: %q", md.LiteralData.FileName)
	}
	// The signed archive is upgraded, with a warning that its signature could not be kept.
	for _, it := range rep.Items {
		if it.Key == "archive/signed-2016.tar.gpg" && !strings.Contains(it.Reason, "signature") {
			t.Errorf("no signature warning: %+v", it)
		}
	}
	// Running again changes nothing.
	rep2, _ := Run(context.Background(), f.st, f.client, f.opts())
	if rep2.Counts[StatusDone] != 0 || rep2.Counts[StatusSkipped] != 3 {
		t.Fatalf("second run %v", rep2.Counts)
	}
}

func TestOpenPGPDryRun(t *testing.T) {
	f := setupPGP(t)
	o := f.opts()
	o.DryRun = true
	rep, _ := Run(context.Background(), f.st, f.client, o)
	if rep.Counts[StatusPlanned] != 3 {
		t.Fatalf("counts %v", rep.Counts)
	}
	for key, before := range f.originals {
		if !bytes.Equal(before, f.read(t, key)) {
			t.Fatalf("dry run changed %s", key)
		}
	}
}

func TestOpenPGPNeverReplacesWithoutVerification(t *testing.T) {
	f := setupPGP(t)
	o := f.opts()
	o.PGPKeys = openpgp.EntityList{f.old} // can decrypt the old file, cannot check the new one
	rep, _ := Run(context.Background(), f.st, f.client, o)
	if rep.Counts[StatusFailed] != 3 {
		t.Fatalf("counts %v", rep.Counts)
	}
	for _, it := range rep.Items {
		if !strings.Contains(it.Reason, "private key") {
			t.Errorf("unhelpful reason: %q", it.Reason)
		}
	}
	for key, before := range f.originals {
		if !bytes.Equal(before, f.read(t, key)) {
			t.Fatalf("%s replaced without verification", key)
		}
	}
}

func TestOpenPGPCorruptInputUntouched(t *testing.T) {
	f := setupPGP(t)
	p := filepath.Join(f.root, "archive/finance-2018.tar.gpg")
	b := bytes.Clone(f.originals["archive/finance-2018.tar.gpg"])
	b[len(b)-5] ^= 0xff
	os.WriteFile(p, b, 0o644)
	rep, _ := Run(context.Background(), f.st, f.client, f.opts())
	if rep.Counts[StatusFailed] != 1 {
		t.Fatalf("counts %v", rep.Counts)
	}
	if after, _ := os.ReadFile(p); !bytes.Equal(after, b) {
		t.Fatal("corrupt file was rewritten")
	}
}

func TestOpenPGPTargetValidation(t *testing.T) {
	f := setupPGP(t)
	o := f.opts()
	o.PGPRecipients = nil
	if _, err := Run(context.Background(), f.st, f.client, o); err == nil || !strings.Contains(err.Error(), "--pgp-recipient") {
		t.Fatalf("missing recipient: %v", err)
	}
	o.PGPRecipients = openpgp.EntityList{f.old}
	if _, err := Run(context.Background(), f.st, f.client, o); err == nil || !strings.Contains(err.Error(), "not post-quantum") {
		t.Fatalf("classical recipient: %v", err)
	}
}

func TestRWPFilesAreLeftAloneUnderOpenPGPPolicy(t *testing.T) {
	f := setupPGP(t)
	kr := f.client.Keys
	kr.Generate("X25519MLKEM768", "")
	ct, _ := f.client.Encrypt([]byte("x"), "pq-hybrid")
	os.WriteFile(filepath.Join(f.root, "data.rwp"), ct, 0o644)
	rep, _ := Run(context.Background(), f.st, f.client, f.opts())
	for _, it := range rep.Items {
		if it.Key == "data.rwp" && (it.Status != StatusSkipped || !strings.Contains(it.Reason, "OpenPGP")) {
			t.Fatalf("RWP file under an OpenPGP policy: %+v", it)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(f.root, "data.rwp")); !bytes.Equal(b, ct) {
		t.Fatal("RWP file changed")
	}
}

func TestOpenPGPKeepOriginal(t *testing.T) {
	f := setupPGP(t)
	o := f.opts()
	o.KeepOriginal = true
	rep, err := Run(context.Background(), f.st, f.client, o)
	if err != nil || rep.Counts[StatusDone] != 3 {
		t.Fatalf("counts %v err %v", rep.Counts, err)
	}
	for key, before := range f.originals {
		if !bytes.Equal(before, f.read(t, key)) {
			t.Fatalf("original %s changed despite KeepOriginal", key)
		}
	}
	copy := f.read(t, "archive/finance-2018.tar.pq.gpg")
	if got, err := decryptWith(t, copy, f.pqPriv); err != nil || got != "finance records" {
		t.Fatalf("post-quantum copy: %q %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(f.root, "archive/hr-2017.tar.pq.asc")); err != nil {
		t.Fatal("armored copy not named .pq.asc")
	}
	// A second run neither redoes the originals nor touches the copies.
	rep2, _ := Run(context.Background(), f.st, f.client, o)
	if rep2.Counts[StatusDone] != 0 || rep2.Counts[StatusFailed] != 0 {
		t.Fatalf("second run %v", rep2.Counts)
	}
}

func TestPQName(t *testing.T) {
	for in, want := range map[string]string{"a/b.tar.gpg": "a/b.tar.pq.gpg", "x.asc": "x.pq.asc", "noext": "noext.pq"} {
		if got := pqName(in); got != want {
			t.Errorf("pqName(%q) = %q, want %q", in, got, want)
		}
	}
}
