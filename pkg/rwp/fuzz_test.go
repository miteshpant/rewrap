package rwp

import (
	"bytes"
	"crypto/rand"
	"io"
	"testing"

	"github.com/miteshpant/rewrap/pkg/kem"
)

// FuzzDecrypt: decrypting attacker-controlled input must fail cleanly and
// never authenticate a modified file.
func FuzzDecrypt(f *testing.F) {
	s := kem.HybridX25519MLKEM768{}
	pub, priv, _ := s.GenerateKey(rand.Reader)
	id := &KEMIdentity{Scheme: s, KID: "k", Private: priv}
	var valid bytes.Buffer
	Encrypt(&valid, bytes.NewReader([]byte("fuzz me")), EncryptOptions{Policy: "p", ChunkSize: 16,
		Recipients: []Wrapper{&KEMRecipient{Scheme: s, KID: "k", Public: pub}}})
	f.Add(valid.Bytes())
	f.Add([]byte("RWP\x01\x00\x00\x00\x05{\"v\":1}"))
	f.Fuzz(func(t *testing.T, data []byte) {
		var out bytes.Buffer
		_, err := Decrypt(&out, bytes.NewReader(data), id)
		if err == nil && !bytes.Equal(data, valid.Bytes()) && out.String() != "fuzz me" {
			t.Fatalf("modified input decrypted to %q", out.String())
		}
		ReadHeader(bytes.NewReader(data))
		Rewrap(io.Discard, bytes.NewReader(data), []Unwrapper{id}, RewrapOptions{Policy: "p",
			Recipients: []Wrapper{&KEMRecipient{Scheme: s, KID: "k", Public: pub}}})
	})
}
