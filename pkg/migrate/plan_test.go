package migrate

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/ProtonMail/go-crypto/openpgp"

	"github.com/miteshpant/rewrap/pkg/agex"
)

// QA MIG-14: a dry run (what "rewrap plan" shows) makes the decisions
// migrate makes: what migrate skips, plan skips, and what migrate refuses,
// plan reports as failing.
func TestPlanAgreesWithMigrate(t *testing.T) {
	agree := func(t *testing.T, run func(dry bool) *Report) {
		t.Helper()
		plan := map[string]Item{}
		for _, it := range run(true).Items {
			plan[it.Key] = it
		}
		want := map[string]string{StatusDone: StatusPlanned, StatusSkipped: StatusSkipped, StatusFailed: StatusFailed}
		for _, it := range run(false).Items {
			p := plan[it.Key]
			if p.Status != want[it.Status] {
				t.Errorf("%s: plan says %s (%s), migrate %s (%s)", it.Key, p.Status, p.Reason, it.Status, it.Reason)
			}
		}
	}

	t.Run("age", func(t *testing.T) {
		f := setupAge(t)
		escrow, _ := age.GenerateX25519Identity()
		var buf bytes.Buffer
		agex.Encrypt(&buf, strings.NewReader("payroll"), []age.Recipient{f.old.Recipient(), escrow.Recipient()}, false)
		os.WriteFile(filepath.Join(f.root, "backups", "two.age"), buf.Bytes(), 0o644)
		agree(t, func(dry bool) *Report {
			o := f.opts()
			o.DryRun = dry
			rep, err := Run(context.Background(), f.st, f.client, o)
			if err != nil {
				t.Fatal(err)
			}
			return rep
		})
	})

	t.Run("openpgp", func(t *testing.T) {
		f := setupPGP(t)
		var buf bytes.Buffer
		escrow, _ := openpgp.NewEntity("Escrow", "", "escrow@example.com", nil)
		w, _ := openpgp.Encrypt(&buf, []*openpgp.Entity{f.old, escrow}, nil, nil, nil)
		w.Write([]byte("two recipients"))
		w.Close()
		os.WriteFile(filepath.Join(f.root, "archive", "two.gpg"), buf.Bytes(), 0o644)
		agree(t, func(dry bool) *Report {
			o := f.opts()
			o.DryRun = dry
			rep, err := Run(context.Background(), f.st, f.client, o)
			if err != nil {
				t.Fatal(err)
			}
			return rep
		})
	})

	t.Run("zip", func(t *testing.T) {
		f := setup(t)
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		e, _ := zw.Create("pub.txt")
		e.Write([]byte("public"))
		zw.Close()
		os.WriteFile(filepath.Join(f.root, "plain.zip"), buf.Bytes(), 0o644)
		if zipBin, err := exec.LookPath("zip"); err == nil {
			os.WriteFile(filepath.Join(f.root, "a.txt"), []byte("secret"), 0o644)
			c := exec.Command(zipBin, "-q", "-P", "pw1", "crypto.zip", "a.txt")
			c.Dir = f.root
			if out, err := c.CombinedOutput(); err != nil {
				t.Fatalf("zip: %v %s", err, out)
			}
		}
		agree(t, func(dry bool) *Report {
			rep, err := Run(context.Background(), f.st, f.client, Options{Target: "zip-aes256", ZipPassword: []byte("pw1"), DryRun: dry})
			if err != nil {
				t.Fatal(err)
			}
			for _, it := range rep.Items {
				if it.Key == "plain.zip" && it.Status != StatusSkipped {
					t.Errorf("dry=%v: plain archive %s, want skipped", dry, it.Status)
				}
			}
			return rep
		})
	})
}
