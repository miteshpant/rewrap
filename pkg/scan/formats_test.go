package scan

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/ProtonMail/go-crypto/openpgp"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/miteshpant/rewrap/pkg/algo"
	"golang.org/x/crypto/ssh"
)

// QA SCAN-18: formats that produced no finding at all.
func TestFormatsAddedAfterQA(t *testing.T) {
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sshPub, _ := ssh.NewPublicKey(&ek.PublicKey)
	csr, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "x"}}, ek)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"}, NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCRLSign | x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true}
	caDER, _ := x509.CreateCertificate(rand.Reader, ca, ca, &ek.PublicKey, ek)
	caCert, _ := x509.ParseCertificate(caDER)
	crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), NextUpdate: time.Now().Add(time.Hour)}, caCert, ek)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	utf16le := []byte{0xFF, 0xFE}
	for _, u := range utf16.Encode([]rune(string(certPEM))) {
		utf16le = append(utf16le, byte(u), byte(u>>8))
	}
	sig, _ := os.ReadFile(filepath.Join("testdata", "cms", "signed-no-smimecap.p7m"))
	smime := "MIME-Version: 1.0\nContent-Type: multipart/signed; protocol=\"application/x-pkcs7-signature\"; micalg=\"sha-256\"; boundary=\"B\"\n\n" +
		"--B\nContent-Type: text/plain\n\nhello\n\n--B\nContent-Type: application/x-pkcs7-signature; name=\"smime.p7s\"\nContent-Transfer-Encoding: base64\n\n" +
		base64.StdEncoding.EncodeToString(sig) + "\n\n--B--\n"
	e, _ := openpgp.NewEntity("Test", "", "t@example.com", &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA})
	var signed bytes.Buffer
	cw, _ := packet.SerializeCompressed(nopWriteCloser{&signed}, packet.CompressionZLIB, nil)
	w, _ := openpgp.Sign(cw, e, nil, nil)
	w.Write([]byte("hello"))
	w.Close()
	cw.Close()

	for name, c := range map[string]struct {
		data   []byte
		format string
		alg    string
	}{
		"age X25519 identity": {[]byte("# created: now\nAGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ\n"), FormatAgeIdentity, "X25519"},
		"age PQ identity":     {[]byte("AGE-SECRET-KEY-PQ-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ\n"), FormatAgeIdentity, "ML-KEM-768+X25519"},
		"PuTTY":               {[]byte("PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: k\nPublic-Lines: 2\nAAAA\nAAAA\nPrivate-Lines: 1\nAAAA\nPrivate-MAC: 00\n"), FormatPuTTY, "Ed25519"},
		"OpenSSH public key":  {ssh.MarshalAuthorizedKey(sshPub), FormatSSHPublic, "ECDSA-P256"},
		"CSR":                 {pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}), FormatCSR, "ECDSA-P-256"},
		"CRL":                 {pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crl}), FormatCRL, "ECDSA-SHA256"},
		"7z AES":              {append(append(append([]byte{}, sevenZipMagic...), make([]byte, 40)...), sevenZipAES...), Format7z, "AES-256"},
		"UTF-16 PEM":          {utf16le, FormatCertificate, "ECDSA-P-256"},
		"detached S/MIME":     {[]byte(smime), FormatCMSSignature, ""},
		"gpg -s":              {signed.Bytes(), FormatPGPSignature, "Ed25519 signature"},
	} {
		f := Detect("x", c.data, Options{})
		if f == nil || f.Format != c.format || c.alg != "" && (len(f.Algorithms) == 0 || f.Algorithms[0].Name != c.alg) {
			t.Errorf("%s: %+v", name, f)
		}
	}
	if f := Detect("README.md", []byte("Add your key, like:\n\n    ssh-ed25519 AAAAC3Nza... you@host\n"), Options{}); f != nil && f.Format == FormatSSHPublic {
		t.Errorf("a document quoting a key: %+v", f)
	}
}

type nopWriteCloser struct{ *bytes.Buffer }

func (nopWriteCloser) Close() error { return nil }

// QA SCAN-20: a PKCS#12 file is described by what it shows: a plain key
// bag is an unencrypted key, a shrouded one an encrypted key, and with
// neither the file does not claim to hold private keys.
func TestPKCS12Descriptions(t *testing.T) {
	encData := []byte{0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x06}
	p12 := func(parts ...[]byte) []byte {
		return append([]byte{0x30, 0x82, 0x01, 0x00}, bytes.Join(parts, make([]byte, 8))...)
	}
	plain := Detect("k.p12", p12(oidKeyBag), Options{})
	if plain == nil || plain.Labels["key_unencrypted"] != "yes" || strings.Contains(plain.Detail, "hidden") {
		t.Errorf("plain key bag: %+v", plain)
	}
	shrouded := Detect("k.p12", p12(oidShroudedKeyBag, encData), Options{})
	if shrouded == nil || !strings.Contains(shrouded.Detail, "contains private keys") || shrouded.Labels["key_unencrypted"] != "" {
		t.Errorf("shrouded key bag: %+v", shrouded)
	}
	certOnly := Detect("c.p12", p12(encData), Options{})
	if certOnly == nil || strings.Contains(certOnly.Detail, "contains private keys") {
		t.Errorf("certificates only: %+v", certOnly)
	}
}

// QA follow-up: a legacy encrypted PEM key (Proc-Type: 4,ENCRYPTED) hides
// its size or curve, but its PEM type still names the family, so the
// finding names it and counts as quantum-vulnerable.
func TestLegacyEncryptedPEMKeyFamily(t *testing.T) {
	for typ, want := range map[string]string{
		"RSA PRIVATE KEY": "RSA",
		"EC PRIVATE KEY":  "EC private key (ECDH or ECDSA)",
		"DSA PRIVATE KEY": "DSA",
	} {
		b := pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: bytes.Repeat([]byte{0x5a}, 64),
			Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-256-CBC,00112233445566778899AABBCCDDEEFF"}})
		f := Detect("k.pem", b, Options{})
		if f == nil || f.Format != FormatPrivateKey || !f.QuantumVulnerable {
			t.Errorf("%s: %+v", typ, f)
			continue
		}
		var names []string
		for _, a := range f.Algorithms {
			names = append(names, a.Name)
		}
		if !strings.Contains(strings.Join(names, ","), want) || !strings.Contains(strings.Join(names, ","), "AES-256-CBC") {
			t.Errorf("%s: algorithms %v, want %q and the PEM cipher", typ, names, want)
		}
	}
}

// SCF-9: JSON Web Keys and key sets are found: a private key as an
// unencrypted private key, public keys by algorithm.
func TestJWK(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	b64 := func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
	rsaPriv := fmt.Sprintf(`{"kty":"RSA","kid":"k1","n":%q,"e":"AQAB","d":%q}`, b64(rk.N.Bytes()), b64(rk.D.Bytes()))
	cases := []struct {
		name, data, format, algo string
	}{
		{"key.jwk", rsaPriv, FormatPrivateKey, "RSA-2048"},
		{"jwks.json", `{"keys":[` + rsaPriv + `]}`, FormatPrivateKey, "RSA-2048"},
		{"ec.json", `{"kty":"EC","crv":"P-256","x":"a","y":"b","d":"c"}`, FormatPrivateKey, "EC P-256 private key (ECDH or ECDSA)"},
		{"pub.json", fmt.Sprintf(`{"keys":[{"kty":"RSA","n":%q,"e":"AQAB"},{"kty":"OKP","crv":"Ed25519","x":"a"}]}`, b64(rk.N.Bytes())), FormatPublicKey, "RSA-2048"},
		{"pq.json", `{"kty":"AKP","alg":"ML-DSA-65","pub":"a"}`, FormatPublicKey, "ML-DSA-65"},
	}
	for _, c := range cases {
		f := Detect(c.name, []byte(c.data), Options{SecrecyYears: 10})
		if f == nil || f.Format != c.format || !hasAlgo(f, c.algo) {
			t.Errorf("%s: %+v", c.name, f)
			continue
		}
		if c.format == FormatPrivateKey && (f.Risk < algo.RiskHigh || f.Labels["key_unencrypted"] != "yes") {
			t.Errorf("%s: private key at %s", c.name, f.Risk)
		}
	}
	if f := Detect("pq.json", []byte(cases[4].data), Options{}); f.QuantumVulnerable {
		t.Errorf("ML-DSA JWK is quantum-vulnerable: %+v", f)
	}
	for _, not := range []string{`{"kty":"oct","k":"abc"}`, `{"kty": 1}`, `{"name":"kty"}`} {
		if f := Detect("x.json", []byte(not), Options{}); f != nil {
			t.Errorf("%s: %+v", not, f)
		}
	}
}
