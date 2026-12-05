package keyring

import (
	"os"
	"path/filepath"
	"testing"
)

// FuzzImportPublic feeds exported public keys received from other people.
func FuzzImportPublic(f *testing.F) {
	kr, err := Open(filepath.Join(f.TempDir(), "k.json"))
	if err != nil {
		f.Fatal(err)
	}
	k, _ := kr.Generate("X25519MLKEM768", "a")
	if b, err := kr.ExportPublic(k.KID); err == nil {
		f.Add(b)
	}
	f.Add([]byte(`{"scheme":"X25519","public":"AAAA"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		kr, err := Open(filepath.Join(t.TempDir(), "k.json"))
		if err != nil {
			t.Fatal(err)
		}
		kr.ImportPublic(b)
	})
}

// FuzzOpen feeds keyring files (a damaged or hostile keyring on disk).
func FuzzOpen(f *testing.F) {
	f.Add([]byte(`{"version":1,"keys":[]}`))
	f.Add([]byte(`{"keys":[{"kid":"x","scheme":"X25519MLKEM768","private":"AA=="}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		p := filepath.Join(t.TempDir(), "k.json")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		Open(p)
	})
}
