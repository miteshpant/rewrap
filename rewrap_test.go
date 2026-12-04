package rewrap

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miteshpant/rewrap/pkg/kem"
	"github.com/miteshpant/rewrap/pkg/keyring"
	"github.com/miteshpant/rewrap/pkg/policy"
	"github.com/miteshpant/rewrap/pkg/rwp"
)

func newClient(t *testing.T, schemes ...string) *Client {
	t.Helper()
	kr, err := keyring.Open(filepath.Join(t.TempDir(), "keyring.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range schemes {
		if _, err := kr.Generate(s, ""); err != nil {
			t.Fatal(err)
		}
	}
	return New(kr, policy.Builtin())
}

func TestEncryptDecryptByPolicy(t *testing.T) {
	c := newClient(t, kem.NameHybrid)
	ct, err := c.Encrypt([]byte("patient record"), "pq-hybrid-25y")
	if err != nil {
		t.Fatal(err)
	}
	h, err := Inspect(ct)
	if err != nil || h.Policy != "pq-hybrid-25y" || h.Recipients[0].Type != kem.NameHybrid {
		t.Fatalf("header %+v err %v", h, err)
	}
	pt, err := c.Decrypt(ct)
	if err != nil || string(pt) != "patient record" {
		t.Fatalf("decrypt: %q %v", pt, err)
	}
}

func TestDefaultPolicy(t *testing.T) {
	c := newClient(t, kem.NameHybrid)
	ct, err := c.Encrypt([]byte("x"), "")
	if err != nil {
		t.Fatal(err)
	}
	if h, _ := Inspect(ct); h.Policy != "pq-hybrid" {
		t.Fatalf("default policy not applied: %q", h.Policy)
	}
}

func TestUpgradeLegacyToPQ(t *testing.T) {
	c := newClient(t, kem.NameX25519, kem.NameHybrid)
	legacy, err := c.Encrypt([]byte("old backup"), "legacy-x25519")
	if err != nil {
		t.Fatal(err)
	}
	ok, reason, err := c.Compliant(legacy, "pq-hybrid")
	if err != nil || ok || reason == "" {
		t.Fatalf("legacy should be non-compliant: ok=%v reason=%q err=%v", ok, reason, err)
	}
	upgraded, err := c.Rewrap(legacy, "pq-hybrid")
	if err != nil {
		t.Fatal(err)
	}
	if ok, reason, _ := c.Compliant(upgraded, "pq-hybrid"); !ok {
		t.Fatalf("upgraded file not compliant: %s", reason)
	}
	pt, err := c.Decrypt(upgraded)
	if err != nil || string(pt) != "old backup" {
		t.Fatalf("decrypt after upgrade: %q %v", pt, err)
	}
}

func TestStreaming(t *testing.T) {
	c := newClient(t, kem.NameHybrid)
	data := strings.Repeat("stream me ", 50_000)
	var ct, pt bytes.Buffer
	if err := c.EncryptStream(&ct, strings.NewReader(data), "pq-hybrid", map[string]string{"name": "big.txt"}); err != nil {
		t.Fatal(err)
	}
	h, err := c.DecryptStream(&pt, &ct)
	if err != nil || pt.String() != data || h.Meta["name"] != "big.txt" {
		t.Fatalf("stream round trip failed: %v", err)
	}
}

func TestErrors(t *testing.T) {
	c := newClient(t) // no keys
	if _, err := c.Encrypt([]byte("x"), "pq-hybrid"); err == nil || !strings.Contains(err.Error(), "keygen") {
		t.Fatalf("missing key should mention keygen, got %v", err)
	}
	c = newClient(t, kem.NameHybrid)
	if _, err := c.Encrypt([]byte("x"), "no-such-policy"); err == nil {
		t.Fatal("unknown policy accepted")
	}
	if _, err := c.Decrypt([]byte("plain text")); err == nil {
		t.Fatal("non-RWP input accepted")
	}
}

type fakeKMS struct{ kek byte }

func (f fakeKMS) Wrap(dek []byte) (rwp.Recipient, error) {
	w := bytes.Clone(dek)
	for i := range w {
		w[i] ^= f.kek
	}
	return rwp.Recipient{Type: "kms:fake", KID: "fake-key", Wrapped: w}, nil
}

func (f fakeKMS) Unwrap(r rwp.Recipient) ([]byte, error) {
	if r.Type != "kms:fake" {
		return nil, rwp.ErrNotForMe
	}
	rec, err := f.Wrap(r.Wrapped) // XOR is its own inverse
	return rec.Wrapped, err
}

func TestPluggableWrapper(t *testing.T) {
	ps := policy.Builtin()
	ps.Policies = append(ps.Policies, policy.Policy{Name: "kms-only", KEM: "kms:fake"})
	kr, _ := keyring.Open(filepath.Join(t.TempDir(), "k.json"))
	c := New(kr, ps)
	c.Register("kms:fake", fakeKMS{kek: 0x5a})
	ct, err := c.Encrypt([]byte("via kms"), "kms-only")
	if err != nil {
		t.Fatal(err)
	}
	pt, err := c.Decrypt(ct)
	if err != nil || string(pt) != "via kms" {
		t.Fatalf("kms round trip: %q %v", pt, err)
	}
}
