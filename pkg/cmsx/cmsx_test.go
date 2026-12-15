package cmsx

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestAESKeyWrapRFC3394(t *testing.T) {
	kek, _ := hex.DecodeString("000102030405060708090A0B0C0D0E0F")
	key, _ := hex.DecodeString("00112233445566778899AABBCCDDEEFF")
	want, _ := hex.DecodeString("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5")
	got, err := aesWrap(kek, key)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("wrap %x %v", got, err)
	}
	back, err := aesUnwrap(kek, got)
	if err != nil || !bytes.Equal(back, key) {
		t.Fatalf("unwrap %x %v", back, err)
	}
	got[3] ^= 1
	if _, err := aesUnwrap(kek, got); err == nil {
		t.Fatal("tampered wrap accepted")
	}
}

func kemPair(t *testing.T, name string) ([]any, []Recipient) {
	t.Helper()
	priv, pub, err := GenerateKEMKey(name)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := ParsePrivateKeys(priv)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := ParseRecipients(pub)
	if err != nil {
		t.Fatal(err)
	}
	return keys, rs
}

func TestMLKEMRoundTrip(t *testing.T) {
	for _, name := range []string{"ML-KEM-768", "ML-KEM-1024"} {
		keys, rs := kemPair(t, name)
		other, _ := kemPair(t, name)
		der, err := Encrypt([]byte("quarterly results"), nil, rs)
		if err != nil {
			t.Fatal(err)
		}
		m, err := Parse(der)
		if err != nil {
			t.Fatal(err)
		}
		if !m.PostQuantum() || m.Recipients()[0] != name {
			t.Errorf("%s: recipients %v", name, m.Recipients())
		}
		got, ct, err := m.Decrypt(keys)
		if err != nil || string(got) != "quarterly results" || !ct.Equal(oidData) {
			t.Fatalf("%s: %q %v %v", name, got, ct, err)
		}
		if _, _, err := m.Decrypt(other); !errors.Is(err, ErrNoKey) && err == nil {
			t.Errorf("%s: another key opened it", name)
		}
		der[len(der)-20] ^= 1 // inside the ciphertext or tag
		if m2, err := Parse(der); err == nil {
			if _, _, err := m2.Decrypt(keys); err == nil {
				t.Errorf("%s: tampered message decrypted", name)
			}
		}
	}
}

func TestBERToDER(t *testing.T) {
	// SEQUENCE (indefinite) { OCTET STRING constructed (indefinite) { "ab", "c" } }
	ber := []byte{0x30, 0x80, 0x24, 0x80, 0x04, 0x02, 'a', 'b', 0x04, 0x01, 'c', 0x00, 0x00, 0x00, 0x00}
	der, err := toDER(ber)
	if err != nil || !bytes.Equal(der, []byte{0x30, 0x05, 0x04, 0x03, 'a', 'b', 'c'}) {
		t.Fatalf("%x %v", der, err)
	}
	for _, bad := range [][]byte{{0x30, 0x80, 0x04, 0x01}, {0x30, 0x85, 1, 2, 3, 4, 5}, {0x04, 0x80}} {
		if _, err := toDER(bad); err == nil {
			t.Errorf("accepted %x", bad)
		}
	}
}

func TestSMIMEType(t *testing.T) {
	in := "MIME-Version: 1.0\nContent-Type: application/pkcs7-mime; smime-type=enveloped-data; name=\"smime.p7m\""
	if got := smimeType(in); !strings.Contains(got, "smime-type=authEnveloped-data; name=") {
		t.Fatal(got)
	}
}

// ---------------------------------------------------------------- OpenSSL

// openssl returns an OpenSSL command with CMS support, or skips. min is the
// minimum version ("3.6" for ML-KEM). REWRAP_OPENSSL names a binary or a
// wrapper script.
func openssl(t *testing.T, min string) string {
	t.Helper()
	bin := os.Getenv("REWRAP_OPENSSL")
	if bin == "" {
		bin = "openssl"
	}
	out, err := exec.Command(bin, "version").Output()
	if err != nil {
		t.Skipf("no openssl: %v", err)
	}
	m := regexp.MustCompile(`^OpenSSL (\d+)\.(\d+)`).FindStringSubmatch(string(out))
	if m == nil {
		t.Skipf("not OpenSSL: %s", out)
	}
	want := strings.SplitN(min, ".", 2)
	maj, _ := strconv.Atoi(m[1])
	mn, _ := strconv.Atoi(m[2])
	wmaj, _ := strconv.Atoi(want[0])
	wmin, _ := strconv.Atoi(want[1])
	if maj < wmaj || maj == wmaj && mn < wmin {
		if os.Getenv("REWRAP_REQUIRE_OPENSSL") != "" {
			t.Fatalf("need OpenSSL %s+, have %s", min, out)
		}
		t.Skipf("need OpenSSL %s+, have %s", min, strings.TrimSpace(string(out)))
	}
	return bin
}

func run(t *testing.T, dir, bin string, args ...string) []byte {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "OPENSSL_CONF=/dev/null")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("openssl %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

// selfSigned writes key.pem and cert.pem for a classical key.
func selfSigned(t *testing.T, dir, name string, key any, usage x509.KeyUsage) {
	t.Helper()
	pub := key.(crypto.Signer).Public()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: usage}
	signer := key
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	p8, _ := x509.MarshalPKCS8PrivateKey(key)
	os.WriteFile(filepath.Join(dir, name+".key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8}), 0o600)
	os.WriteFile(filepath.Join(dir, name+".crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
}

// Messages OpenSSL encrypts to classical keys are upgraded to ML-KEM and
// decrypt to the same content.
func TestUpgradeOpenSSLMessages(t *testing.T) {
	bin := openssl(t, "3.0")
	dir := t.TempDir()
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	selfSigned(t, dir, "rsa", rk, x509.KeyUsageKeyEncipherment)
	selfSigned(t, dir, "ec", ek, x509.KeyUsageKeyAgreement)
	content := bytes.Repeat([]byte("payroll 2026\n"), 500)
	os.WriteFile(filepath.Join(dir, "msg.txt"), content, 0o600)
	kemKeys, rcpts := kemPair(t, "ML-KEM-768")

	cases := []struct {
		name string
		args []string
		key  any
		enc  Encoding
	}{
		{"rsa-pkcs1-aes256cbc.der", []string{"-aes-256-cbc", "-outform", "DER", "rsa.crt"}, rk, DER},
		{"rsa-oaep.pem", []string{"-aes-128-cbc", "-outform", "PEM", "-recip", "rsa.crt", "-keyopt", "rsa_padding_mode:oaep", "-keyopt", "rsa_oaep_md:sha256"}, rk, PEM},
		{"ec-3des.smime", []string{"-des3", "ec.crt"}, ek, SMIME},
		{"ec-gcm-stream.der", []string{"-aes-128-gcm", "-stream", "-outform", "DER", "ec.crt"}, ek, DER},
		{"rsa-and-ec.der", []string{"-aes-192-cbc", "-outform", "DER", "rsa.crt", "ec.crt"}, ek, DER},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			args := append([]string{"cms", "-encrypt", "-binary", "-in", "msg.txt", "-out", c.name}, c.args...)
			run(t, dir, bin, args...)
			data, _ := os.ReadFile(filepath.Join(dir, c.name))
			m, err := Parse(data)
			if err != nil {
				t.Fatal(err)
			}
			if m.Encoding != c.enc || m.PostQuantum() {
				t.Fatalf("encoding %v pq %v", m.Encoding, m.PostQuantum())
			}
			if _, _, err := m.Decrypt(kemKeys); err == nil {
				t.Fatal("decrypted with an unrelated key")
			}
			out, got, err := Upgrade(data, []any{c.key}, rcpts)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, content) {
				t.Fatal("content differs")
			}
			nm, err := Parse(out)
			if err != nil {
				t.Fatal(err)
			}
			if nm.Encoding != c.enc || !nm.PostQuantum() {
				t.Fatalf("upgraded: encoding %v recipients %v", nm.Encoding, nm.Recipients())
			}
			back, _, err := nm.Decrypt(kemKeys)
			if err != nil || !bytes.Equal(back, content) {
				t.Fatalf("upgraded message: %v", err)
			}
			if c.enc == SMIME && !bytes.Contains(out, []byte("smime-type=authEnveloped-data")) {
				t.Errorf("S/MIME header not updated:\n%s", out[:200])
			}
		})
	}
}

// OpenSSL 3.6+ decrypts what Rewrap writes, and Rewrap decrypts what it
// writes, with keys and certificates made by either.
func TestOpenSSLInteropMLKEM(t *testing.T) {
	bin := openssl(t, "3.6")
	dir := t.TempDir()
	content := []byte("signed contract, keep 25 years\n")
	os.WriteFile(filepath.Join(dir, "msg.txt"), content, 0o600)

	// 1. Rewrap key, Rewrap encrypts, OpenSSL decrypts.
	priv, pub, _ := GenerateKEMKey("ML-KEM-768")
	os.WriteFile(filepath.Join(dir, "rw.key"), priv, 0o600)
	rs, _ := ParseRecipients(pub)
	der, err := Encrypt(content, nil, rs)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "rw.der"), der, 0o600)
	if got := run(t, dir, bin, "cms", "-decrypt", "-inform", "DER", "-in", "rw.der", "-inkey", "rw.key", "-binary"); !bytes.Equal(got, content) {
		t.Fatalf("openssl decrypted %q", got)
	}

	// 2. OpenSSL key and certificate (subject key identifier), OpenSSL
	// encrypts, Rewrap decrypts; Rewrap encrypts to the certificate,
	// OpenSSL decrypts with -recip.
	run(t, dir, bin, "genpkey", "-algorithm", "ML-KEM-1024", "-out", "os.key")
	run(t, dir, bin, "pkey", "-in", "os.key", "-pubout", "-out", "os.pub")
	os.WriteFile(filepath.Join(dir, "req.cnf"), []byte("[req]\ndistinguished_name=dn\n[dn]\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "ext.cnf"), []byte("keyUsage=keyEncipherment\nsubjectKeyIdentifier=hash\n"), 0o600)
	run(t, dir, bin, "req", "-config", "req.cnf", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "ca.key", "-out", "ca.crt", "-subj", "/CN=Test CA", "-days", "2")
	run(t, dir, bin, "x509", "-new", "-force_pubkey", "os.pub", "-CA", "ca.crt", "-CAkey", "ca.key", "-subj", "/CN=recipient", "-days", "2", "-out", "os.crt", "-extfile", "ext.cnf")
	run(t, dir, bin, "cms", "-encrypt", "-binary", "-aes-256-gcm", "-in", "msg.txt", "-out", "os.pem", "-outform", "PEM", "os.crt")
	keyPEM, _ := os.ReadFile(filepath.Join(dir, "os.key"))
	keys, err := ParsePrivateKeys(keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "os.pem"))
	m, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if got, _, err := m.Decrypt(keys); err != nil || !bytes.Equal(got, content) {
		t.Fatalf("rewrap decrypting openssl: %v", err)
	}
	certPEM, _ := os.ReadFile(filepath.Join(dir, "os.crt"))
	rs, err = ParseRecipients(certPEM)
	if err != nil {
		t.Fatal(err)
	}
	der, _ = Encrypt(content, nil, rs)
	os.WriteFile(filepath.Join(dir, "rw2.der"), der, 0o600)
	if got := run(t, dir, bin, "cms", "-decrypt", "-inform", "DER", "-in", "rw2.der", "-inkey", "os.key", "-recip", "os.crt", "-binary"); !bytes.Equal(got, content) {
		t.Fatalf("openssl -recip decrypted %q", got)
	}

	// 3. An upgraded S/MIME message opens in OpenSSL.
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	selfSigned(t, dir, "rsa", rk, x509.KeyUsageKeyEncipherment)
	run(t, dir, bin, "cms", "-encrypt", "-in", "msg.txt", "-out", "old.eml", "rsa.crt")
	old, _ := os.ReadFile(filepath.Join(dir, "old.eml"))
	up, _, err := Upgrade(old, []any{rk}, rs)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "new.eml"), up, 0o600)
	got := run(t, dir, bin, "cms", "-decrypt", "-in", "new.eml", "-inkey", "os.key")
	if !bytes.Equal(bytes.ReplaceAll(got, []byte("\r\n"), []byte("\n")), content) {
		t.Fatalf("openssl on upgraded S/MIME: %q", got)
	}
}

// A PEM file holding the message and something more is refused, not cut
// down to the message.
func TestParseRefusesExtraPEM(t *testing.T) {
	msg := "-----BEGIN PKCS7-----\nMAA=\n-----END PKCS7-----\n"
	if _, err := Parse([]byte(msg + "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n")); err == nil || !strings.Contains(err.Error(), "more than the message") {
		t.Fatalf("extra block: %v", err)
	}
}

// QA CRYPTO-6: RFC 5083 requires authAttrs, with a content-type attribute,
// when the content type is not id-data, and authenticates them as the GCM
// AAD, so that the content type cannot be changed (signedData to data)
// unnoticed. OpenSSL 3.6 cannot parse authAttrs in AuthEnvelopedData, so
// they are an option; by default the output stays readable by OpenSSL.
func TestAuthAttrsForNonDataContent(t *testing.T) {
	signedData := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	priv, pub, _ := GenerateKEMKey("ML-KEM-768")
	rs, _ := ParseRecipients(pub)
	keys, err := ParsePrivateKeys(priv)
	if err != nil {
		t.Fatal(err)
	}
	content := []byte("inner signed message")
	der, err := EncryptWith(content, signedData, rs, Options{AuthAttrs: true})
	if err != nil {
		t.Fatal(err)
	}
	m, err := Parse(der)
	if err != nil {
		t.Fatal(err)
	}
	var attrs []attribute
	if _, err := asn1.UnmarshalWithParams(m.aenv.AuthAttrs.FullBytes, &attrs, "set,tag:1"); err != nil || len(attrs) != 1 || !attrs[0].Type.Equal(oidContentTypeAttr) {
		t.Fatalf("authAttrs %x: %v %+v", m.aenv.AuthAttrs.FullBytes, err, attrs)
	}
	var ct asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(attrs[0].Values[0].FullBytes, &ct); err != nil || !ct.Equal(signedData) {
		t.Fatalf("content-type attribute %v: %v", ct, err)
	}
	got, gotType, err := m.Decrypt(keys)
	if err != nil || !bytes.Equal(got, content) || !gotType.Equal(signedData) {
		t.Fatalf("decrypt: %q %v %v", got, gotType, err)
	}
	// Changing the content type of EncryptedContentInfo to id-data is
	// detected: it no longer matches the authenticated attribute.
	oid := []byte{0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02}
	i := bytes.Index(der, oid)
	if i < 0 {
		t.Fatal("content type not found")
	}
	forged := bytes.Clone(der)
	forged[i+10] = 0x01
	if m, err := Parse(forged); err == nil {
		if _, _, err := m.Decrypt(keys); err == nil {
			t.Fatal("changed content type decrypted")
		}
	}
	// Removing the attributes breaks the tag.
	m.aenv.AuthAttrs = asn1.RawValue{}
	if _, _, err := m.Decrypt(keys); err == nil {
		t.Fatal("message without its authenticated attributes decrypted")
	}
	// id-data needs no authAttrs and gets none; neither does the default.
	for _, d := range [][]byte{must(EncryptWith(content, nil, rs, Options{AuthAttrs: true})), must(Encrypt(content, signedData, rs))} {
		if m, _ := Parse(d); len(m.aenv.AuthAttrs.FullBytes) != 0 {
			t.Fatal("unexpected authAttrs")
		}
	}

	bin := openssl(t, "3.6")
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "k.key"), priv, 0o600)
	os.WriteFile(filepath.Join(dir, "s.der"), must(Encrypt(content, signedData, rs)), 0o600)
	if got := run(t, dir, bin, "cms", "-decrypt", "-inform", "DER", "-in", "s.der", "-inkey", "k.key", "-binary"); !bytes.Equal(got, content) {
		t.Fatalf("openssl decrypted %q", got)
	}
	// If OpenSSL learns to read authAttrs, the option can become the
	// default: this tells us.
	os.WriteFile(filepath.Join(dir, "a.der"), der, 0o600)
	cmd := exec.Command(bin, "cms", "-decrypt", "-inform", "DER", "-in", "a.der", "-inkey", "k.key", "-binary")
	cmd.Dir, cmd.Env = dir, append(os.Environ(), "OPENSSL_CONF=/dev/null")
	if out, err := cmd.CombinedOutput(); err == nil && bytes.Equal(out, content) {
		t.Log("this OpenSSL reads RFC 5083 authAttrs: consider making Options.AuthAttrs the default")
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}
