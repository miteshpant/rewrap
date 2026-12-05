package agex

import (
	"bytes"
	"io"
	"testing"

	"filippo.io/age"
)

// FuzzFile: age files from disk are untrusted; detection and decryption must
// fail cleanly.
func FuzzFile(f *testing.F) {
	id, err := GenerateIdentity()
	if err != nil {
		f.Fatal(err)
	}
	var bin, arm bytes.Buffer
	Encrypt(&bin, bytes.NewReader([]byte("fuzz me")), []age.Recipient{id.Recipient()}, false)
	Encrypt(&arm, bytes.NewReader([]byte("fuzz me")), []age.Recipient{id.Recipient()}, true)
	f.Add(bin.Bytes())
	f.Add(arm.Bytes())
	f.Add([]byte("age-encryption.org/v1\n-> X25519 a\nb\n--- c\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		IsPostQuantum(data)
		if r, err := Decrypt(bytes.NewReader(data), []age.Identity{id}); err == nil {
			io.Copy(io.Discard, r)
		}
	})
}

// FuzzRecipients: recipient files must never yield a classical recipient.
func FuzzRecipients(f *testing.F) {
	id, _ := GenerateIdentity()
	f.Add(id.Recipient().String() + "\n")
	f.Add("age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq\n")
	f.Fuzz(func(t *testing.T, s string) {
		rs, err := ParseRecipients(bytes.NewReader([]byte(s)))
		if err != nil {
			return
		}
		for _, r := range rs {
			if _, ok := r.(*age.HybridRecipient); !ok {
				t.Fatalf("classical recipient accepted: %T", r)
			}
		}
	})
}
