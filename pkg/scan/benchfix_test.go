package scan

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"strings"
	"testing"
	"time"
)

// Regression tests for the gaps the detection benchmark found
// (internal/scanbench, docs/benchmark.md).

func TestEmptyPEMBlockIsNotAKey(t *testing.T) {
	data := []byte("-----BEGIN RSA PRIVATE KEY-----\n-----END RSA PRIVATE KEY-----\n")
	if f := Detect("truncated.pem", data, Options{}); f != nil {
		t.Fatalf("empty PEM block reported: %+v", f)
	}
}

func TestDERPrivateKeys(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pk8, _ := x509.MarshalPKCS8PrivateKey(rk)
	sec1, _ := x509.MarshalECPrivateKey(ek)
	for name, der := range map[string][]byte{
		"pkcs8.der": pk8,
		"pkcs1.der": x509.MarshalPKCS1PrivateKey(rk),
		"sec1.der":  sec1,
	} {
		f := Detect(name, der, Options{SecrecyYears: 10})
		if f == nil || f.Format != FormatPrivateKey || !f.QuantumVulnerable {
			t.Errorf("%s: %+v", name, f)
		}
	}
	// A DER certificate is still a certificate, not a key.
	if f := Detect("c.der", selfSigned(t, rk, &rk.PublicKey, time.Now().AddDate(1, 0, 0)), Options{}); f == nil || f.Format != FormatCertificate {
		t.Fatalf("DER certificate: %+v", f)
	}
}

func TestIndentedKeyInYAML(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	key := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rk)}))
	yaml := "tls:\n  key: |\n    " + strings.ReplaceAll(strings.TrimSpace(key), "\n", "\n    ") + "\nport: 443\n"
	keys := embeddedKeys([]byte(yaml))
	if len(keys) != 1 {
		t.Fatalf("found %d keys", len(keys))
	}
	if f := Detect("k", keys[0], Options{}); f == nil || f.Format != FormatPrivateKey || !f.QuantumVulnerable {
		t.Fatalf("indented key: %+v", f)
	}
}

func TestJKSCertificatesAreRead(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	der := selfSigned(t, rk, &rk.PublicKey, time.Now().AddDate(1, 0, 0))
	var b bytes.Buffer
	w := func(v any) { binary.Write(&b, binary.BigEndian, v) }
	str := func(s string) { w(uint16(len(s))); b.WriteString(s) }
	w(uint32(0xFEEDFEED))
	w(uint32(2))
	w(uint32(1))
	w(uint32(2)) // trusted certificate entry
	str("ca")
	w(uint64(0))
	str("X.509")
	w(uint32(len(der)))
	b.Write(der)
	b.Write(make([]byte, 20)) // digest
	f := Detect("trust.jks", b.Bytes(), Options{SecrecyYears: 10})
	if f == nil || f.Format != FormatJKS || !f.QuantumVulnerable || !hasAlgo(f, "RSA") {
		t.Fatalf("JKS with an RSA certificate: %+v", f)
	}
	// Truncated keystores must not panic or invent certificates.
	for n := 8; n < b.Len(); n += 7 {
		Detect("trust.jks", b.Bytes()[:n], Options{})
	}
}

func TestPKCS12WithKeyIsQuantumVulnerable(t *testing.T) {
	data := append([]byte{0x30, 0x82, 0x01, 0x00, 0x02, 0x01, 0x03}, oidShroudedKeyBag...)
	f := Detect("server.p12", data, Options{SecrecyYears: 10})
	if f == nil || f.Format != FormatPKCS12 || !f.QuantumVulnerable {
		t.Fatalf("PKCS#12 with a private key: %+v", f)
	}
}

func TestOpenSSL3KeyGeneration(t *testing.T) {
	for _, src := range []string{
		"EVP_PKEY *k = EVP_RSA_gen(2048);",
		`EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)3072);`,
		`EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);`,
		`EVP_PKEY *k = EVP_EC_gen("P-256");`,
	} {
		f := Detect("k.c", []byte("#include <openssl/evp.h>\nvoid f(void) {\n    "+src+"\n}\n"), Options{})
		if f == nil || f.Format != FormatCode || !f.QuantumVulnerable {
			t.Errorf("%s: %+v", src, f)
		}
	}
}
