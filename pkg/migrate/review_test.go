package migrate

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miteshpant/rewrap"
	"github.com/miteshpant/rewrap/pkg/kem"
	"github.com/miteshpant/rewrap/pkg/keyring"
	"github.com/miteshpant/rewrap/pkg/policy"
	"github.com/miteshpant/rewrap/pkg/rwp"
	"github.com/miteshpant/rewrap/pkg/store"
)

// REM-2: a file shared with another team's key must not be re-encrypted to
// this keyring's key alone: the other team would lose access silently.
func TestRekeyKeepsOrRefusesOtherRecipients(t *testing.T) {
	root := t.TempDir()
	a, _ := keyring.Open(filepath.Join(t.TempDir(), "a.json"))
	ka, _ := a.Generate(kem.NameX25519, "team a legacy")
	a.Generate(kem.NameHybrid, "team a pq")
	b, _ := keyring.Open(filepath.Join(t.TempDir(), "b.json"))
	kb, _ := b.Generate(kem.NameHybrid, "team b")
	// Team B's public key is even in team A's keyring: still not team A's
	// to drop.
	pub, _ := b.ExportPublic(kb.KID)
	if _, err := a.ImportPublic(pub); err != nil {
		t.Fatal(err)
	}
	wa, _ := a.Recipient(ka.KID)
	wb, _ := b.Recipient(kb.KID)
	var ct bytes.Buffer
	if err := rwp.Encrypt(&ct, strings.NewReader("shared secret"), rwp.EncryptOptions{Policy: "legacy-x25519", Recipients: []rwp.Wrapper{wa, wb}}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "shared.rwp")
	os.WriteFile(path, ct.Bytes(), 0o600)
	st, _ := store.Open(context.Background(), root)
	cl := rewrap.New(a, policy.Builtin())

	for _, dry := range []bool{true, false} {
		for _, headerOnly := range []bool{false, true} {
			rep, err := Run(context.Background(), st, cl, Options{Target: "pq-hybrid", DryRun: dry, HeaderOnly: headerOnly})
			if err != nil {
				t.Fatal(err)
			}
			if rep.Counts[StatusFailed] != 1 || !strings.Contains(rep.Items[0].Reason, kb.KID) {
				t.Fatalf("dry=%v header-only=%v: %+v", dry, headerOnly, rep.Items)
			}
			if got, _ := os.ReadFile(path); !bytes.Equal(got, ct.Bytes()) {
				t.Fatal("the shared file was changed")
			}
		}
	}
	// Team B can still read it.
	if _, err := rewrap.New(b, policy.Builtin()).Decrypt(ct.Bytes()); err != nil {
		t.Fatal(err)
	}
	// Dropping them is possible, but only when asked.
	rep, err := Run(context.Background(), st, cl, Options{Target: "pq-hybrid", AllowFewerRecipients: true})
	if err != nil || rep.Counts[StatusDone] != 1 {
		t.Fatalf("--allow-fewer-recipients: %v %+v", err, rep)
	}
}

// REM-3: migrating to a classical policy must not downgrade post-quantum
// files, and the report must say the target is not post-quantum.
func TestMigrateNeverDowngradesPostQuantumFiles(t *testing.T) {
	weak, err := policy.Parse([]byte(`{"policies":[{"name":"weak","kem":"X25519","secrecy_years":1}],"default":"weak"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		ps     *policy.Set
		target string
	}{
		{"legacy", policy.Builtin(), "legacy-x25519"},
		{"weak default", weak, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			kr, _ := keyring.Open(filepath.Join(t.TempDir(), "k.json"))
			kr.Generate(kem.NameX25519, "legacy")
			kr.Generate(kem.NameHybrid, "pq")
			pq, err := rewrap.New(kr, policy.Builtin()).Encrypt([]byte("secret"), "pq-hybrid")
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(root, "pq.rwp")
			os.WriteFile(path, pq, 0o600)
			st, _ := store.Open(context.Background(), root)
			rep, err := Run(context.Background(), st, rewrap.New(kr, tc.ps), Options{Target: tc.target})
			if err != nil {
				t.Fatal(err)
			}
			if rep.Counts[StatusSkipped] != 1 || rep.Counts[StatusDone] != 0 || !strings.Contains(rep.Items[0].Reason, "weaken") {
				t.Fatalf("post-quantum file downgraded: %+v", rep.Items)
			}
			if got, _ := os.ReadFile(path); !bytes.Equal(got, pq) {
				t.Fatal("the file was changed")
			}
			if len(rep.Warnings) == 0 || !strings.Contains(strings.Join(rep.Warnings, " "), "not post-quantum") {
				t.Fatalf("no warning: %v", rep.Warnings)
			}
		})
	}
}
