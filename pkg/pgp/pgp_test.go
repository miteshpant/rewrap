package pgp

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

func TestGenerateKeyIsPostQuantum(t *testing.T) {
	k, err := GenerateKey("Archive Key", "archive@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(k.PrivateArmored), "PRIVATE KEY BLOCK") || !strings.Contains(string(k.PublicArmored), "PUBLIC KEY BLOCK") {
		t.Fatal("armored key blocks missing")
	}
	priv, err := ReadKeyRing(bytes.NewReader(k.PrivateArmored), "")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ReadKeyRing(bytes.NewReader(k.PublicArmored), "")
	if err != nil {
		t.Fatal(err)
	}
	if !IsPostQuantumKey(priv[0]) || !IsPostQuantumKey(pub[0]) {
		t.Fatal("generated key is not post-quantum")
	}
	if pub[0].PrivateKey != nil {
		t.Fatal("public export contains private key material")
	}
	if k.Fingerprint == "" {
		t.Fatal("no fingerprint")
	}
}

func TestClassicalKeyIsNotPostQuantum(t *testing.T) {
	e, err := openpgp.NewEntity("Old", "", "old@example.com", &packet.Config{Algorithm: packet.PubKeyAlgoRSA, RSABits: 2048})
	if err != nil {
		t.Fatal(err)
	}
	if IsPostQuantumKey(e) {
		t.Fatal("RSA key reported as post-quantum")
	}
}

func TestEncryptDecryptRoundTripPreservesArmorAndName(t *testing.T) {
	k, _ := GenerateKey("A", "a@example.com")
	ring, _ := ReadKeyRing(bytes.NewReader(k.PrivateArmored), "")
	for _, armored := range []bool{false, true} {
		var ct bytes.Buffer
		err := Encrypt(&ct, strings.NewReader("ledger 2019"), ring, EncryptOptions{Armor: armored, FileName: "ledger.csv"})
		if err != nil {
			t.Fatal(err)
		}
		if got := bytes.HasPrefix(ct.Bytes(), []byte("-----BEGIN PGP MESSAGE")); got != armored {
			t.Fatalf("armored=%v but output armor=%v", armored, got)
		}
		md, err := Decrypt(bytes.NewReader(ct.Bytes()), ring)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(md.UnverifiedBody)
		if err != nil || string(body) != "ledger 2019" || md.LiteralData.FileName != "ledger.csv" {
			t.Fatalf("round trip: %q %v name=%q", body, err, md.LiteralData.FileName)
		}
		if !MessageIsPostQuantum(ct.Bytes()) {
			t.Fatal("message not detected as post-quantum")
		}
	}
}

func TestEncryptRefusesClassicalRecipients(t *testing.T) {
	e, _ := openpgp.NewEntity("Old", "", "old@example.com", &packet.Config{Algorithm: packet.PubKeyAlgoRSA, RSABits: 2048})
	err := Encrypt(io.Discard, strings.NewReader("x"), openpgp.EntityList{e}, EncryptOptions{})
	if err == nil || !strings.Contains(err.Error(), "not post-quantum") {
		t.Fatalf("classical recipient accepted: %v", err)
	}
}

func TestReadKeyRingFileWithPassphrase(t *testing.T) {
	e, _ := openpgp.NewEntity("P", "", "p@example.com", &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA})
	if err := e.EncryptPrivateKeys([]byte("pw"), nil); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	w, _ := armorEncode(&buf, openpgp.PrivateKeyType)
	e.SerializePrivateWithoutSigning(w, nil)
	w.Close()
	p := filepath.Join(t.TempDir(), "k.asc")
	os.WriteFile(p, buf.Bytes(), 0o600)
	if _, err := ReadKeyRingFile(p, "wrong"); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	ring, err := ReadKeyRingFile(p, "pw")
	if err != nil || ring[0].PrivateKey.Encrypted {
		t.Fatalf("passphrase-protected key not unlocked: %v", err)
	}
}

// QA finding MIG-2: a file holding more than one message, or text around
// the armor, must not pass as one message: rewriting it from the first
// message alone loses the rest.
func TestOpenMessageAcceptsExactlyOneMessage(t *testing.T) {
	e, err := openpgp.NewEntity("Old", "", "old@example.com", &packet.Config{Algorithm: packet.PubKeyAlgoRSA, RSABits: 2048})
	if err != nil {
		t.Fatal(err)
	}
	enc := func(text string, armored bool) []byte {
		var buf bytes.Buffer
		var w io.WriteCloser = nopCloser{&buf}
		if armored {
			w, _ = armor.Encode(&buf, "PGP MESSAGE", nil)
		}
		pt, err := openpgp.Encrypt(w, []*openpgp.Entity{e}, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(pt, text)
		pt.Close()
		w.Close()
		return buf.Bytes()
	}
	a1, a2 := enc("first secret", true), enc("second secret", true)
	b1, b2 := enc("first secret", false), enc("second secret", false)
	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	cases := map[string]struct {
		in []byte
		ok bool
	}{
		"armored":              {a1, true},
		"armored, blank lines": {join([]byte("\n\n"), a1, []byte("\n\n")), true},
		"binary":               {b1, true},
		"two armored":          {join(a1, a2), false},
		"two binary":           {join(b1, b2), false},
		"text after armor":     {join(a1, []byte("\nkeep: account 12345\n")), false},
		"text before armor":    {join([]byte("Hi,\n"), a1), false},
	}
	for name, c := range cases {
		m, err := OpenMessage(bytes.NewReader(c.in), openpgp.EntityList{e})
		if err == nil {
			if _, rerr := io.ReadAll(m.Details.UnverifiedBody); rerr != nil {
				t.Fatalf("%s: %v", name, rerr)
			}
			err = m.Finish()
		}
		if c.ok && err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
		if !c.ok && !errors.Is(err, ErrNotOneMessage) {
			t.Errorf("%s: accepted (err %v): the rest of the file would be lost", name, err)
		}
	}
}

type nopCloser struct{ io.Writer }

func (nopCloser) Close() error { return nil }

// QA CRYPTO-7: new v6 keys advertise SEIPDv2, and messages to them use a v6
// PKESK and SEIPDv2 (AEAD) rather than a v3 PKESK and SEIPDv1 (CFB + MDC).
// Keys that do not advertise SEIPDv2 still get SEIPDv1.
func TestNewKeysGetAEADMessages(t *testing.T) {
	versions := func(ring openpgp.EntityList) (pkesk, seipd int) {
		var ct bytes.Buffer
		if err := Encrypt(&ct, strings.NewReader("x"), ring, EncryptOptions{}); err != nil {
			t.Fatal(err)
		}
		pr := packet.NewReader(bytes.NewReader(ct.Bytes()))
		for {
			p, err := pr.Next()
			if err != nil {
				return
			}
			switch p := p.(type) {
			case *packet.EncryptedKey:
				pkesk = p.Version
			case *packet.SymmetricallyEncrypted:
				seipd = p.Version
				if !MessageIsPostQuantum(ct.Bytes()) {
					t.Fatal("message not detected as post-quantum")
				}
				md, err := Decrypt(bytes.NewReader(ct.Bytes()), ring)
				if err != nil {
					t.Fatal(err)
				}
				if b, err := io.ReadAll(md.UnverifiedBody); err != nil || string(b) != "x" {
					t.Fatalf("decrypt: %q %v", b, err)
				}
				return
			}
		}
	}
	k, _ := GenerateKey("A", "a@example.com")
	ring, _ := ReadKeyRing(bytes.NewReader(k.PrivateArmored), "")
	sig, _ := ring[0].PrimarySelfSignature()
	if !sig.SEIPDv2 {
		t.Fatal("new key does not advertise SEIPDv2")
	}
	if pkesk, seipd := versions(ring); pkesk != 6 || seipd != 2 {
		t.Fatalf("new key: PKESK v%d, SEIPD v%d; want v6, v2", pkesk, seipd)
	}
	// A key made without SEIPDv2 (as earlier versions made them).
	old, err := openpgp.NewEntity("Old", "", "old@example.com", &packet.Config{Algorithm: packet.PubKeyAlgoMldsa65Ed25519, V6Keys: true, DefaultCipher: packet.CipherAES256})
	if err != nil {
		t.Fatal(err)
	}
	if pkesk, seipd := versions(openpgp.EntityList{old}); pkesk != 3 || seipd != 1 {
		t.Fatalf("key without SEIPDv2: PKESK v%d, SEIPD v%d; want v3, v1", pkesk, seipd)
	}
}
