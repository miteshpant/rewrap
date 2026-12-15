//go:build unix

package migrate

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
)

// QA MIG-12: an import written next to the original gets its access.
func TestImportTakesOriginalsAccess(t *testing.T) {
	f := setup(t)
	orig := filepath.Join(f.root, "archive/finance.gpg")
	os.Chmod(orig, 0o600)
	if os.Geteuid() == 0 {
		os.Chown(orig, 65534, 65534)
	}
	rep, err := Run(context.Background(), f.st, f.client, Options{Target: "pq-hybrid", PGPKeys: openpgp.EntityList{f.pgp}})
	if err != nil || rep.Counts[StatusFailed] != 0 {
		t.Fatalf("%v %+v", err, rep.Items)
	}
	fi, err := os.Stat(orig + ImportSuffix)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode() != 0o600 {
		t.Errorf("import mode %v, want the original's 0600", fi.Mode())
	}
	if os.Geteuid() == 0 {
		if sys := fi.Sys().(*syscall.Stat_t); sys.Uid != 65534 || sys.Gid != 65534 {
			t.Errorf("import owner %d:%d, want the original's", sys.Uid, sys.Gid)
		}
	}
}
