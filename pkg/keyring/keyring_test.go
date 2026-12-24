package keyring

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"github.com/miteshpant/rewrap/pkg/kem"
	"github.com/miteshpant/rewrap/pkg/rwp"
)

func TestGenerateSaveLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keyring.json")
	kr, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	k, err := kr.Generate(kem.NameHybrid, "prod backups")
	if err != nil {
		t.Fatal(err)
	}
	if k.KID == "" || k.Status != StatusActive || len(k.Private) == 0 {
		t.Fatalf("bad key %+v", k)
	}
	if err := kr.Save(); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(path)
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("keyring mode %v, want 0600", st.Mode().Perm())
		}
	}
	kr2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := kr2.Get(k.KID)
	if !ok || !bytes.Equal(got.Public, k.Public) || got.Label != "prod backups" {
		t.Fatalf("reloaded key mismatch: %+v", got)
	}
}

func TestKIDIsStableAndSchemeBound(t *testing.T) {
	a := KIDFor(kem.NameHybrid, []byte("pub"))
	if a != KIDFor(kem.NameHybrid, []byte("pub")) {
		t.Fatal("KID not stable")
	}
	if a == KIDFor(kem.NameX25519, []byte("pub")) {
		t.Fatal("KID ignores scheme")
	}
}

func TestActiveRotationAndDecryptWithRetired(t *testing.T) {
	kr, _ := Open(filepath.Join(t.TempDir(), "k.json"))
	old, _ := kr.Generate(kem.NameHybrid, "")
	act, err := kr.Active(kem.NameHybrid)
	if err != nil || act.KID != old.KID {
		t.Fatalf("active = %v, %v", act, err)
	}

	var ct bytes.Buffer
	w, _ := kr.Recipient(old.KID)
	if err := rwp.Encrypt(&ct, bytes.NewReader([]byte("s")), rwp.EncryptOptions{Policy: "p", Recipients: []rwp.Wrapper{w}}); err != nil {
		t.Fatal(err)
	}

	newer, _ := kr.Rotate(kem.NameHybrid, "rotated")
	act, _ = kr.Active(kem.NameHybrid)
	if act.KID != newer.KID {
		t.Fatal("rotate did not make the new key active")
	}
	if k, _ := kr.Get(old.KID); k.Status != StatusRetired {
		t.Fatalf("old key status %q, want retired", k.Status)
	}
	// Retired keys must still decrypt old data.
	var out bytes.Buffer
	if _, err := rwp.Decrypt(&out, bytes.NewReader(ct.Bytes()), kr.Identities()...); err != nil || out.String() != "s" {
		t.Fatalf("retired key cannot decrypt: %v", err)
	}
}

func TestPublicOnlyKeys(t *testing.T) {
	src, _ := Open(filepath.Join(t.TempDir(), "a.json"))
	k, _ := src.Generate(kem.NameHybrid, "partner")
	pubJSON, err := src.ExportPublic(k.KID)
	if err != nil {
		t.Fatal(err)
	}
	dst, _ := Open(filepath.Join(t.TempDir(), "b.json"))
	imported, err := dst.ImportPublic(pubJSON)
	if err != nil || imported.KID != k.KID || len(imported.Private) != 0 {
		t.Fatalf("import: %+v %v", imported, err)
	}
	if _, err := dst.Recipient(k.KID); err != nil {
		t.Fatalf("cannot encrypt to imported public key: %v", err)
	}
	if len(dst.Identities()) != 0 {
		t.Fatal("public-only key offered as identity")
	}
	// Tampered public key (KID mismatch) is refused.
	bad := bytes.Replace(pubJSON, []byte(k.KID), []byte("rk_0000000000000000"), 1)
	if _, err := dst.ImportPublic(bad); err == nil {
		t.Fatal("KID mismatch accepted")
	}
}

func TestErrors(t *testing.T) {
	kr, _ := Open(filepath.Join(t.TempDir(), "k.json"))
	if _, err := kr.Generate("RSA", ""); err == nil {
		t.Fatal("unknown scheme accepted")
	}
	if _, err := kr.Active(kem.NameHybrid); err == nil {
		t.Fatal("Active on empty keyring")
	}
	if _, err := kr.Recipient("nope"); err == nil {
		t.Fatal("unknown kid accepted")
	}
	p := filepath.Join(t.TempDir(), "corrupt.json")
	os.WriteFile(p, []byte("{not json"), 0o600)
	if _, err := Open(p); err == nil {
		t.Fatal("corrupt keyring accepted")
	}
}

func TestSigningKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k.json")
	kr, _ := Open(path)
	kr.Generate(kem.NameHybrid, "")
	s, err := kr.Generate("Ed25519MLDSA65", "release signing")
	if err != nil {
		t.Fatal(err)
	}
	kr.Save()
	kr2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := kr2.ActiveSigner("Ed25519MLDSA65")
	if err != nil || got.KID != s.KID {
		t.Fatalf("ActiveSigner: %+v %v", got, err)
	}
	if len(kr2.Identities()) != 1 {
		t.Fatal("signing keys must not be offered as decryption identities")
	}
	if _, err := kr2.Recipient(s.KID); err == nil {
		t.Fatal("signing key usable as an encryption recipient")
	}
	if _, err := kr2.ActiveSigner("X25519MLKEM768"); err == nil {
		t.Fatal("KEM key returned as signer")
	}
}

// Keys added by commands running at the same time are all kept.
func TestConcurrentSaves(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k.json")
	var wg sync.WaitGroup
	kids := make(chan string, 10)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			kr, err := Open(path)
			if err != nil {
				t.Error(err)
				return
			}
			k, err := kr.Generate("X25519MLKEM768", "")
			if err != nil {
				t.Error(err)
				return
			}
			if err := kr.Save(); err != nil {
				t.Error(err)
				return
			}
			kids <- k.KID
		}()
	}
	wg.Wait()
	close(kids)
	kr, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, k := range kr.Keys() {
		have[k.KID] = true
	}
	for kid := range kids {
		if !have[kid] {
			t.Errorf("key %s reported saved is missing", kid)
		}
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 || kr.Loose {
		t.Errorf("mode %v", fi.Mode())
	}
	os.Chmod(path, 0o644)
	if kr, _ := Open(path); !kr.Loose {
		t.Error("a world-readable keyring is not flagged")
	}
}
