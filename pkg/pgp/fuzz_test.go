package pgp

import (
	"bytes"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
)

// FuzzMessage: OpenPGP messages from disk are untrusted; detection and
// decryption must fail cleanly.
func FuzzMessage(f *testing.F) {
	k, err := GenerateKey("fuzz", "fuzz@example.com")
	if err != nil {
		f.Fatal(err)
	}
	keys, _ := ReadKeyRing(bytes.NewReader(k.PrivateArmored), "")
	var msg bytes.Buffer
	Encrypt(&msg, bytes.NewReader([]byte("fuzz me")), keys, EncryptOptions{})
	f.Add(msg.Bytes())
	f.Add([]byte("-----BEGIN PGP MESSAGE-----\n\nwcBMA\n-----END PGP MESSAGE-----\n"))
	f.Add([]byte{0x85, 0x01, 0x0c, 0x03})
	f.Fuzz(func(t *testing.T, data []byte) {
		MessageIsPostQuantum(data)
		Decrypt(bytes.NewReader(data), openpgp.EntityList(keys))
	})
}

// FuzzKeyRing: key files are untrusted input too.
func FuzzKeyRing(f *testing.F) {
	k, _ := GenerateKey("fuzz", "fuzz@example.com")
	f.Add(k.PublicArmored)
	f.Add([]byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nxsBN\n-----END PGP PUBLIC KEY BLOCK-----\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		el, err := ReadKeyRing(bytes.NewReader(data), "")
		if err == nil {
			for _, e := range el {
				IsPostQuantumKey(e)
			}
		}
	})
}
