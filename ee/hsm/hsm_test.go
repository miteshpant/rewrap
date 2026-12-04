//go:build cgo

package hsm

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/miteshpant/rewrap"
	"github.com/miteshpant/rewrap/pkg/keyring"
	"github.com/miteshpant/rewrap/pkg/kms"
	"github.com/miteshpant/rewrap/pkg/policy"
	"github.com/miteshpant/rewrap/pkg/rwp"
)

func softHSM(t *testing.T) Config {
	t.Helper()
	module := ""
	for _, p := range []string{"/usr/lib/softhsm/libsofthsm2.so", "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so", "/opt/homebrew/lib/softhsm/libsofthsm2.so"} {
		if _, err := os.Stat(p); err == nil {
			module = p
			break
		}
	}
	util, err := exec.LookPath("softhsm2-util")
	if module == "" || err != nil {
		t.Skip("SoftHSM not installed")
	}
	dir := t.TempDir()
	conf := filepath.Join(dir, "softhsm2.conf")
	os.WriteFile(conf, []byte("directories.tokendir = "+dir+"\nobjectstore.backend = file\nlog.level = ERROR\n"), 0o600)
	t.Setenv("SOFTHSM2_CONF", conf)
	if out, err := exec.Command(util, "--init-token", "--free", "--label", "rewrap-test", "--so-pin", "12345678", "--pin", "87654321").CombinedOutput(); err != nil {
		t.Fatalf("init token: %v %s", err, out)
	}
	t.Setenv("REWRAP_HSM_PIN", "87654321")
	return Config{Module: module, TokenLabel: "rewrap-test", KeyLabel: "rewrap-kek", CreateKey: true}
}

func TestWrapUnwrapOnSoftHSM(t *testing.T) {
	cfg := softHSM(t)
	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	dek := make([]byte, 32)
	rand.Read(dek)
	r, err := h.Wrap(dek)
	if err != nil {
		t.Fatal(err)
	}
	if r.Type != "kms:pkcs11" || r.KID != "pkcs11:token=rewrap-test;object=rewrap-kek" || bytes.Contains(r.Wrapped, dek) {
		t.Fatalf("recipient %+v", r)
	}
	got, err := h.Unwrap(r)
	if err != nil || !bytes.Equal(got, dek) {
		t.Fatalf("unwrap: %v", err)
	}
	bad := r
	bad.Wrapped = bytes.Clone(r.Wrapped)
	bad.Wrapped[len(bad.Wrapped)-1] ^= 1
	if _, err := h.Unwrap(bad); err == nil {
		t.Fatal("tampered wrapped key accepted")
	}
	other := r
	other.KID = "pkcs11:token=x;object=y"
	if _, err := h.Unwrap(other); !errors.Is(err, rwp.ErrNotForMe) {
		t.Fatalf("foreign kid: %v", err)
	}
	// A second session finds the persisted key instead of creating one.
	h2, err := Open(Config{Module: cfg.Module, TokenLabel: cfg.TokenLabel, KeyLabel: cfg.KeyLabel})
	if err != nil {
		t.Fatal(err)
	}
	defer h2.Close()
	if got, err := h2.Unwrap(r); err != nil || !bytes.Equal(got, dek) {
		t.Fatalf("reopened HSM cannot unwrap: %v", err)
	}
}

func TestPolicyThroughKMSConfig(t *testing.T) {
	cfg := softHSM(t)
	raw, _ := json.Marshal(map[string]any{"pkcs11": cfg})
	p := filepath.Join(t.TempDir(), "kms.json")
	os.WriteFile(p, raw, 0o600)
	provs, err := kms.LoadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	ps := policy.Builtin()
	ps.Policies = append(ps.Policies, policy.Policy{Name: "hsm", KEM: "kms:pkcs11", SecrecyYears: 30})
	kr, _ := keyring.Open(filepath.Join(t.TempDir(), "k.json"))
	c := rewrap.New(kr, ps)
	kms.Register(c, provs)
	ct, err := c.Encrypt([]byte("in the HSM"), "hsm")
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := c.Decrypt(ct); err != nil || string(pt) != "in the HSM" {
		t.Fatalf("decrypt: %q %v", pt, err)
	}
	if _, err := Open(Config{Module: cfg.Module, TokenLabel: "missing", KeyLabel: "k"}); err == nil {
		t.Fatal("missing token accepted")
	}
}
