package scan

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"golang.org/x/crypto/ssh"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/kem"
	"github.com/miteshpant/rewrap/pkg/policy"
	"github.com/miteshpant/rewrap/pkg/rwp"
)

var defaultOpts = Options{SecrecyYears: 5}

func mustDetect(t *testing.T, name string, data []byte) *Finding {
	t.Helper()
	f := Detect(name, data, defaultOpts)
	if f == nil {
		t.Fatalf("%s: nothing detected", name)
	}
	return f
}

func hasAlgo(f *Finding, sub string) bool {
	for _, a := range f.Algorithms {
		if strings.Contains(strings.ToUpper(a.Name), strings.ToUpper(sub)) {
			return true
		}
	}
	return false
}

func TestPlainDataIsIgnored(t *testing.T) {
	for _, d := range [][]byte{nil, []byte("hello world"), []byte("{\"json\": true}"), bytes.Repeat([]byte{0}, 4096)} {
		if f := Detect("x.txt", d, defaultOpts); f != nil {
			t.Fatalf("plain data detected as %s", f.Format)
		}
	}
}

func pgpEntity(t *testing.T, cfg *packet.Config) *openpgp.Entity {
	t.Helper()
	e, err := openpgp.NewEntity("Test", "", "test@example.com", cfg)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func pgpEncrypt(t *testing.T, to *openpgp.Entity, armored bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	var w = &buf
	var aw interface {
		Write([]byte) (int, error)
		Close() error
	}
	if armored {
		a, err := armor.Encode(w, "PGP MESSAGE", nil)
		if err != nil {
			t.Fatal(err)
		}
		aw = a
	}
	var dst interface{ Write([]byte) (int, error) } = w
	if aw != nil {
		dst = aw
	}
	pw, err := openpgp.Encrypt(dst, []*openpgp.Entity{to}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	pw.Write([]byte("secret backup"))
	pw.Close()
	if aw != nil {
		aw.Close()
	}
	return buf.Bytes()
}

func TestOpenPGPRSA(t *testing.T) {
	e := pgpEntity(t, &packet.Config{Algorithm: packet.PubKeyAlgoRSA, RSABits: 2048})
	for _, armored := range []bool{false, true} {
		f := mustDetect(t, "backup.gpg", pgpEncrypt(t, e, armored))
		if f.Format != FormatOpenPGP || !f.QuantumVulnerable || !hasAlgo(f, "RSA") {
			t.Fatalf("armored=%v: %+v", armored, f)
		}
		if f.Risk < algo.RiskHigh {
			t.Fatalf("risk %v", f.Risk)
		}
		if f.Migrate != MigrateWithKey {
			t.Fatalf("migrate = %q", f.Migrate)
		}
		if len(f.KIDs) == 0 {
			t.Fatal("PGP key id not reported")
		}
	}
}

func TestOpenPGPECC(t *testing.T) {
	e := pgpEntity(t, &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA})
	f := mustDetect(t, "m.pgp", pgpEncrypt(t, e, false))
	if !f.QuantumVulnerable {
		t.Fatalf("ECDH PGP should be quantum-vulnerable: %+v", f)
	}
}

func TestOpenPGPSymmetric(t *testing.T) {
	var buf bytes.Buffer
	w, err := openpgp.SymmetricallyEncrypt(&buf, []byte("pw"), nil, &packet.Config{DefaultCipher: packet.CipherAES256})
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte("x"))
	w.Close()
	f := mustDetect(t, "sym.gpg", buf.Bytes())
	if f.QuantumVulnerable || !hasAlgo(f, "AES-256") {
		t.Fatalf("symmetric PGP: %+v", f)
	}
}

func TestOpenPGPPublicKeyBlock(t *testing.T) {
	e := pgpEntity(t, &packet.Config{Algorithm: packet.PubKeyAlgoRSA, RSABits: 1024})
	var buf bytes.Buffer
	a, _ := armor.Encode(&buf, openpgp.PublicKeyType, nil)
	e.Serialize(a)
	a.Close()
	f := mustDetect(t, "pub.asc", buf.Bytes())
	if f.Format != FormatOpenPGPKey || f.Risk != algo.RiskCritical {
		t.Fatalf("RSA-1024 PGP key: %+v", f)
	}
}

func TestAge(t *testing.T) {
	classical := "age-encryption.org/v1\n-> X25519 SVrzdFfkPxf0LPHOUGB1gNb9E5Vr8EUDa9kxk04iQ0o\n0OrTkKHpE7klNLd0k+9Uam5hkQkzMxaqKcIPRIO1sNE\n--- gxhoSa5BciRDt8lOpYNcx4EYtKpS0CJ06F3ZwN82VaM\n\x00\x01"
	f := mustDetect(t, "a.age", []byte(classical))
	if f.Format != FormatAge || !f.QuantumVulnerable {
		t.Fatalf("age X25519: %+v", f)
	}
	pq := "age-encryption.org/v1\n-> mlkem768x25519 abc\nxyz\n--- mac\n"
	f = mustDetect(t, "b.age", []byte(pq))
	if f.QuantumVulnerable {
		t.Fatalf("age mlkem768x25519 should be PQ: %+v", f)
	}
	scrypt := "age-encryption.org/v1\n-> scrypt salt 18\nxyz\n--- mac\n"
	f = mustDetect(t, "c.age", []byte(scrypt))
	if f.QuantumVulnerable {
		t.Fatalf("passphrase age should not be QV: %+v", f)
	}
	armored := "-----BEGIN AGE ENCRYPTED FILE-----\n" + base64.StdEncoding.EncodeToString([]byte(classical)) + "\n-----END AGE ENCRYPTED FILE-----\n"
	if f := mustDetect(t, "d.age", []byte(armored)); !f.QuantumVulnerable {
		t.Fatalf("armored age: %+v", f)
	}
}

func jwe(header string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(header)) + ".a2V5.aXY.Y2lwaGVy.dGFn"
}

func TestJWE(t *testing.T) {
	cases := []struct {
		hdr     string
		qv      bool
		minRisk algo.Risk
	}{
		{`{"alg":"RSA-OAEP-256","enc":"A256GCM"}`, true, algo.RiskHigh},
		{`{"alg":"RSA1_5","enc":"A128CBC-HS256"}`, true, algo.RiskCritical},
		{`{"alg":"ECDH-ES+A256KW","enc":"A256GCM"}`, true, algo.RiskHigh},
		{`{"alg":"dir","enc":"A256GCM"}`, false, algo.RiskNone},
	}
	for _, c := range cases {
		f := mustDetect(t, "token.jwe", []byte(jwe(c.hdr)))
		if f.Format != FormatJWE || f.QuantumVulnerable != c.qv || f.Risk < c.minRisk {
			t.Fatalf("%s: %+v", c.hdr, f)
		}
	}
	// A JWS (3 parts) is not a JWE.
	jws := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`)) + ".e30.c2ln"
	if f := Detect("t.jwt", []byte(jws), defaultOpts); f != nil && f.Format == FormatJWE {
		t.Fatal("JWS detected as JWE")
	}
}

func selfSigned(t *testing.T, key any, pub any, notAfter time.Time) []byte {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestPEMCertificate(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der := selfSigned(t, k, &k.PublicKey, time.Now().Add(365*24*time.Hour))
	f := mustDetect(t, "server.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if f.Format != FormatCertificate || !f.QuantumVulnerable || !hasAlgo(f, "ECDSA") {
		t.Fatalf("cert: %+v", f)
	}
	if f.Labels["subject"] != "CN=example.com" || f.Labels["not_after"] == "" {
		t.Fatalf("labels: %v", f.Labels)
	}
	// DER-encoded certificates are detected too.
	if f := mustDetect(t, "server.der", der); f.Format != FormatCertificate {
		t.Fatalf("DER cert: %+v", f)
	}
}

func TestExpiredCertificateNoted(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der := selfSigned(t, k, &k.PublicKey, time.Now().Add(-time.Minute))
	f := mustDetect(t, "old.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if !strings.Contains(f.Detail, "expired") {
		t.Fatalf("expiry not noted: %q", f.Detail)
	}
}

func TestUnencryptedPrivateKeys(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 1024)
	f := mustDetect(t, "id_rsa.pem", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rk)}))
	if f.Format != FormatPrivateKey || f.Risk != algo.RiskCritical || !strings.Contains(f.Detail, "unencrypted") {
		t.Fatalf("RSA-1024 key: %+v", f)
	}
	if !hasAlgo(f, "RSA-1024") {
		t.Fatalf("key size not reported: %+v", f.Algorithms)
	}

	ek, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p8, _ := x509.MarshalPKCS8PrivateKey(ek)
	f = mustDetect(t, "k.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8}))
	if f.Risk < algo.RiskHigh || !hasAlgo(f, "P-384") {
		t.Fatalf("PKCS#8 EC key: %+v", f)
	}

	f = mustDetect(t, "enc.pem", pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte{0x30, 0x00}}))
	if f.Format != FormatPrivateKey || strings.Contains(f.Detail, "unencrypted") {
		t.Fatalf("encrypted PKCS#8: %+v", f)
	}
}

func TestOpenSSHKey(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	blk, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	f := mustDetect(t, "id_ed25519", pem.EncodeToMemory(blk))
	if f.Format != FormatSSHKey || !hasAlgo(f, "Ed25519") || !strings.Contains(f.Detail, "unencrypted") {
		t.Fatalf("ssh key: %+v", f)
	}
	blk, _ = ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("pw"))
	f = mustDetect(t, "id_ed25519_enc", pem.EncodeToMemory(blk))
	if strings.Contains(f.Detail, "unencrypted") || !hasAlgo(f, "AES-256-CTR") {
		t.Fatalf("encrypted ssh key: %+v", f)
	}
}

func zipHeader(flags, method uint16) []byte {
	b := make([]byte, 30)
	copy(b, "PK\x03\x04")
	binary.LittleEndian.PutUint16(b[6:], flags)
	binary.LittleEndian.PutUint16(b[8:], method)
	return append(b, []byte("file.txt")...)
}

func TestZip(t *testing.T) {
	f := mustDetect(t, "a.zip", zipHeader(1, 8))
	if f.Format != FormatZip || f.Risk != algo.RiskCritical || !hasAlgo(f, "ZipCrypto") {
		t.Fatalf("ZipCrypto: %+v", f)
	}
	f = mustDetect(t, "b.zip", zipHeader(1, 99))
	if f.Risk > algo.RiskLow {
		t.Fatalf("WinZip AES: %+v", f)
	}
	if f := Detect("c.zip", zipHeader(0, 8), defaultOpts); f != nil {
		t.Fatalf("unencrypted zip detected: %+v", f)
	}
}

var (
	oidEnvelopedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 3}
	oidRSA           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidDESEDE3CBC    = asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 7}
	oidData          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
)

type algID struct{ Algorithm asn1.ObjectIdentifier }
type ktri struct {
	Version int
	RID     []byte
	KeyAlg  algID
	EncKey  []byte
}
type eci struct {
	ContentType asn1.ObjectIdentifier
	Alg         algID
}
type enveloped struct {
	Version int
	RIs     []ktri `asn1:"set"`
	ECI     eci
}
type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     enveloped `asn1:"explicit,tag:0"`
}

func TestCMSEnvelopedData(t *testing.T) {
	der, err := asn1.Marshal(contentInfo{oidEnvelopedData, enveloped{0, []ktri{{0, []byte{1}, algID{oidRSA}, []byte{2}}}, eci{oidData, algID{oidDESEDE3CBC}}}})
	if err != nil {
		t.Fatal(err)
	}
	f := mustDetect(t, "mail.p7m", der)
	if f.Format != FormatCMS || !f.QuantumVulnerable || !hasAlgo(f, "RSA") || !hasAlgo(f, "3DES") || f.Risk != algo.RiskCritical {
		t.Fatalf("CMS: %+v", f)
	}
	smime := "Content-Type: application/pkcs7-mime; smime-type=enveloped-data\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString(der)
	if f := mustDetect(t, "mail.eml", []byte(smime)); f.Format != FormatCMS {
		t.Fatalf("S/MIME: %+v", f)
	}
}

func TestOpenSSLEnc(t *testing.T) {
	f := mustDetect(t, "db.enc", append([]byte("Salted__12345678"), make([]byte, 32)...))
	if f.Format != FormatOpenSSL || f.Risk < algo.RiskMedium {
		t.Fatalf("openssl enc: %+v", f)
	}
}

func TestJavaKeystores(t *testing.T) {
	if f := mustDetect(t, "keystore.jks", []byte{0xFE, 0xED, 0xFE, 0xED, 0, 0, 0, 2}); f.Format != FormatJKS {
		t.Fatalf("JKS: %+v", f)
	}
	if f := mustDetect(t, "k.jceks", []byte{0xCE, 0xCE, 0xCE, 0xCE, 0, 0, 0, 2}); f.Format != FormatJKS {
		t.Fatalf("JCEKS: %+v", f)
	}
}

func TestPKCS12ByExtension(t *testing.T) {
	f := mustDetect(t, "client.p12", []byte{0x30, 0x82, 0x01, 0x00, 0x02, 0x01, 0x03})
	if f.Format != FormatPKCS12 || f.Risk < algo.RiskMedium {
		t.Fatalf("PKCS#12: %+v", f)
	}
}

func TestRWP(t *testing.T) {
	s := kem.X25519{}
	pub, _, _ := s.GenerateKey(rand.Reader)
	var buf bytes.Buffer
	rwp.Encrypt(&buf, strings.NewReader("x"), rwp.EncryptOptions{Policy: "legacy-x25519", Recipients: []rwp.Wrapper{&rwp.KEMRecipient{Scheme: s, KID: "rk_1", Public: pub}}})
	f := mustDetect(t, "x.rwp", buf.Bytes())
	if f.Format != FormatRWP || !f.QuantumVulnerable || f.Migrate != MigrateRewrap || f.Policy != "legacy-x25519" || f.KIDs[0] != "rk_1" {
		t.Fatalf("legacy RWP: %+v", f)
	}

	h := kem.HybridX25519MLKEM768{}
	pub, _, _ = h.GenerateKey(rand.Reader)
	buf.Reset()
	rwp.Encrypt(&buf, strings.NewReader("x"), rwp.EncryptOptions{Policy: "pq-hybrid", Recipients: []rwp.Wrapper{&rwp.KEMRecipient{Scheme: h, KID: "rk_2", Public: pub}}})
	f = mustDetect(t, "y.rwp", buf.Bytes())
	if f.QuantumVulnerable || f.Risk != algo.RiskNone {
		t.Fatalf("PQ RWP: %+v", f)
	}
}

type fixedWrap rwp.Recipient

func (f fixedWrap) Wrap([]byte) (rwp.Recipient, error) { return rwp.Recipient(f), nil }

// QA CRYPTO-9: a kms: recipient is quantum-safe only when its key is known to
// be symmetric. A Vault recipient wrapped by an RSA transit key, or an
// unknown kms: type, must not be reported as "no risk".
func TestKMSRecipientsByKeyType(t *testing.T) {
	vault := func(n int) rwp.Recipient {
		return rwp.Recipient{Type: "kms:vault", KID: "transit/k", Wrapped: []byte("vault:v1:" + base64.StdEncoding.EncodeToString(make([]byte, n)))}
	}
	for _, c := range []struct {
		r    rwp.Recipient
		risk algo.Risk
		qv   bool
	}{
		{vault(60), algo.RiskNone, false},
		{vault(256), algo.RiskHigh, true},
		{rwp.Recipient{Type: "kms:custom", KID: "k", Wrapped: []byte("x")}, algo.RiskMedium, false},
	} {
		var buf bytes.Buffer
		if err := rwp.Encrypt(&buf, strings.NewReader("x"), rwp.EncryptOptions{Policy: "p", Recipients: []rwp.Wrapper{fixedWrap(c.r)}}); err != nil {
			t.Fatal(err)
		}
		f := mustDetect(t, "k.rwp", buf.Bytes())
		if f.Risk < c.risk || f.QuantumVulnerable != c.qv {
			t.Errorf("%s (%d bytes wrapped): risk %v, quantum-vulnerable %v; want at least %v, %v (%+v)", c.r.Type, len(c.r.Wrapped), f.Risk, f.QuantumVulnerable, c.risk, c.qv, f.Algorithms)
		}
	}
}

func TestSecrecyYearsRaisesRisk(t *testing.T) {
	f := Detect("t.jwe", []byte(jwe(`{"alg":"RSA-OAEP-256","enc":"A256GCM"}`)), Options{SecrecyYears: 25})
	if f.Risk != algo.RiskCritical {
		t.Fatalf("25y secrecy RSA risk %v, want critical", f.Risk)
	}
}

func TestBase64WrappedContent(t *testing.T) {
	e := pgpEntity(t, &packet.Config{Algorithm: packet.PubKeyAlgoRSA, RSABits: 2048})
	raw := pgpEncrypt(t, e, false)
	f := Detect("column-value", []byte(base64.StdEncoding.EncodeToString(raw)), defaultOpts)
	if f == nil || f.Format != FormatOpenPGP || !strings.Contains(f.Detail, "base64") {
		t.Fatalf("base64 PGP: %+v", f)
	}
	// Ordinary base64 text that decodes to nothing recognizable stays silent.
	if f := Detect("x", []byte(base64.StdEncoding.EncodeToString([]byte("just some text that is long enough"))), defaultOpts); f != nil {
		t.Fatalf("plain base64 detected: %+v", f)
	}
}

func TestSignatureFormats(t *testing.T) {
	e := pgpEntity(t, &packet.Config{Algorithm: packet.PubKeyAlgoRSA, RSABits: 2048})
	var buf bytes.Buffer
	if err := openpgp.ArmoredDetachSign(&buf, e, strings.NewReader("contract"), nil); err != nil {
		t.Fatal(err)
	}
	f := mustDetect(t, "contract.pdf.asc", buf.Bytes())
	if f.Format != FormatPGPSignature || !f.QuantumVulnerable || !strings.Contains(f.Advice, "rewrap sign --anchor") {
		t.Fatalf("PGP signature: %+v", f)
	}
	der, _ := asn1.Marshal(struct {
		ContentType asn1.ObjectIdentifier
		Alg         asn1.ObjectIdentifier
	}{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}, oidRSA})
	if f := mustDetect(t, "doc.p7s", der); f.Format != FormatCMSSignature || !hasAlgo(f, "RSA") {
		t.Fatalf("CMS signature: %+v", f)
	}
	rws := []byte(`{"rws": 1, "alg": "Ed25519MLDSA65", "signed": "2026-12-01T00:00:00Z", "sha512": "AA==", "sig": "AA=="}`)
	if f := mustDetect(t, "contract.pdf.rws", rws); f.Format != FormatRWS || f.QuantumVulnerable || f.Risk != algo.RiskNone {
		t.Fatalf("RWS: %+v", f)
	}
}

func TestTargetPolicyForOtherFormats(t *testing.T) {
	ps := policy.Builtin()
	e := pgpEntity(t, &packet.Config{Algorithm: packet.PubKeyAlgoRSA, RSABits: 2048})
	f := Detect("a.gpg", pgpEncrypt(t, e, false), Options{SecrecyYears: 5, Policies: ps, Target: "openpgp-pq"})
	if !strings.Contains(f.Advice, "--policy openpgp-pq") || !strings.Contains(f.Detail, "not compliant") {
		t.Fatalf("OpenPGP under openpgp-pq: advice=%q detail=%q", f.Advice, f.Detail)
	}
	classical := "age-encryption.org/v1\n-> X25519 abc\nxyz\n--- mac\n"
	f = Detect("b.age", []byte(classical), Options{Policies: ps, Target: "age-pq"})
	if !strings.Contains(f.Advice, "--policy age-pq") {
		t.Fatalf("age under age-pq: %q", f.Advice)
	}
	// A format the policy does not cover gets no policy advice.
	f = Detect("b.age", []byte(classical), Options{Policies: ps, Target: "openpgp-pq"})
	if strings.Contains(f.Advice, "--policy") {
		t.Fatalf("unrelated policy advice: %q", f.Advice)
	}
}

func TestPrivateKeyVerdicts(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(ec)
	ecPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	f := Detect("k.pem", ecPEM, Options{SecrecyYears: 25})
	// An EC key can do ECDH as well as ECDSA: with a 25-year secrecy horizon
	// it is critical, like any quantum-vulnerable key-establishment key.
	if f == nil || f.Risk != algo.RiskCritical || !f.QuantumVulnerable {
		t.Fatalf("EC private key at 25 years: %+v", f)
	}
	if f.Labels["key_unencrypted"] != "yes" {
		t.Fatalf("unencrypted key not labelled: %+v", f.Labels)
	}

	// An encrypted PKCS#8 key still holds a classical private key.
	enc := pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte{0x30, 0x03, 0x02, 0x01, 0x00}})
	f = Detect("enc.pem", enc, Options{SecrecyYears: 25})
	if f == nil || !f.QuantumVulnerable || f.Risk < algo.RiskHigh {
		t.Fatalf("encrypted private key hides quantum exposure: %+v", f)
	}
}

func TestPKCS12IsDetectedByContent(t *testing.T) {
	// A minimal PFX: SEQUENCE { INTEGER 3, ContentInfo { pkcs7-data, ... } }
	type contentInfo struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue `asn1:"explicit,tag:0"`
	}
	ci := contentInfo{Type: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}, Content: asn1.RawValue{Tag: 4, Bytes: []byte("safe contents")}}
	p12, err := asn1.Marshal(struct {
		Version int
		Auth    contentInfo
	}{3, ci})
	if err != nil {
		t.Fatal(err)
	}
	a, b := Detect("a.p12", p12, Options{}), Detect("backup.bin", p12, Options{})
	if a == nil || b == nil || b.Format != FormatPKCS12 {
		t.Fatalf("PKCS#12 depends on the file name: %+v vs %+v", a, b)
	}
}

// A DER certificate under 256 bytes uses the short length form (0x30 0x81)
// and must be recognised like a longer one (0x30 0x82).
func TestShortDERCertificate(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	if len(der) >= 256 || der[1] != 0x81 {
		t.Fatalf("fixture is %d bytes (%#x); want the short form", len(der), der[1])
	}
	f := Detect("tiny.der", der, Options{})
	if f == nil || f.Format != FormatCertificate || !hasAlgo(f, "Ed25519") {
		t.Fatalf("short DER certificate: %+v", f)
	}
	// Trailing bytes after the certificate are tolerated, as before.
	if f := Detect("tiny.cer", append(der, 0, 0), Options{}); f == nil || f.Format != FormatCertificate {
		t.Fatalf("with trailing bytes: %+v", f)
	}
}

// QA findings SCAN-3 and SCAN-4, on messages made by OpenSSL 3.0
// (testdata/cms): a signed message's SMIMECapabilities list is not a
// finding, and ECDH key agreement with OpenSSL's default KDF is found.
func TestCMSFromOpenSSL(t *testing.T) {
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join("testdata", "cms", name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	with := mustDetect(t, "signed.p7m", read("signed-with-smimecap.p7m"))
	without := mustDetect(t, "signed.p7m", read("signed-no-smimecap.p7m"))
	for _, f := range []*Finding{with, without} {
		if f.Format != FormatCMSSignature || f.Risk != algo.RiskHigh || hasAlgo(f, "3DES") || hasAlgo(f, "RC2") || hasAlgo(f, "DES-CBC") {
			t.Errorf("signed message: risk %v, algorithms %+v", f.Risk, f.Algorithms)
		}
	}
	ecdh := mustDetect(t, "mail.p7m", read("ecdh-enveloped.p7m"))
	// Key exchange (not a signature), so the secrecy rule raises it to
	// critical in a scan, as the CLI shows.
	keyExchange := false
	for _, a := range ecdh.Algorithms {
		keyExchange = keyExchange || (a.Name == "ECDH" && a.Kind == algo.Asymmetric && a.QuantumVulnerable)
	}
	if ecdh.Format != FormatCMS || !keyExchange || hasAlgo(ecdh, "ECDSA") {
		t.Errorf("ECDH enveloped data: risk %v, algorithms %+v", ecdh.Risk, ecdh.Algorithms)
	}
}

// QA findings SCAN-1, SCAN-2, SCAN-14: post-quantum and other keys Go does
// not parse are named from their SubjectPublicKeyInfo, never "<nil>" or a
// Go type name, and rated by what they are.
func TestKeysNamedFromSPKI(t *testing.T) {
	want := map[string]struct {
		algo string
		qv   bool
	}{
		"mlkem768-cert.pem":                 {"ML-KEM-768", false},
		"mlkem768-pub.pem":                  {"ML-KEM-768", false},
		"mldsa65-cert.pem":                  {"ML-DSA-65", false},
		"slhdsa128s-cert.pem":               {"SLH-DSA-SHA2-128s", false},
		"composite-mldsa65-p256-cert.pem":   {"ML-DSA hybrid", false},
		"composite-mlkem768-x25519-pub.pem": {"ML-KEM hybrid", false},
		"ed448-cert.pem":                    {"Ed448", true},
		"x25519-cert.pem":                   {"X25519", true},
		"rsapss-key-cert.pem":               {"RSA-2048", true},
	}
	for name, w := range want {
		b, err := os.ReadFile(filepath.Join("testdata", "pq", name))
		if err != nil {
			t.Fatal(err)
		}
		f := Detect(name, b, defaultOpts)
		if f == nil {
			t.Errorf("%s: not detected", name)
			continue
		}
		if !hasAlgo(f, w.algo) || f.QuantumVulnerable != w.qv {
			t.Errorf("%s: algorithms %+v, quantum_vulnerable %v; want %s, %v", name, f.Algorithms, f.QuantumVulnerable, w.algo, w.qv)
		}
		if !w.qv && f.Risk != algo.RiskNone {
			t.Errorf("%s: post-quantum but rated %v", name, f.Risk)
		}
	}
}

// QA CRYPTO-1: a Rewrap file whose header Rewrap refuses (here a member
// name Go would fold onto "recipients") is reported, not left out.
func TestRefusedRWPHeaderIsReported(t *testing.T) {
	js := []byte(`{"v":1,"policy":"pq-hybrid","aead":"AES-256-GCM","chunk_size":65536,"salt":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","recipients":[{"type":"X25519"}],"recipientſ":[{"type":"X25519MLKEM768"}]}`)
	data := append([]byte{'R', 'W', 'P', 0x01}, binary.BigEndian.AppendUint32(nil, uint32(len(js)))...)
	data = append(append(data, js...), make([]byte, 32+64)...)
	f := detectRWP("x.rwp", data, Options{})
	if f == nil {
		t.Fatal("a refused RWP header was skipped")
	}
	f.finalize(Options{})
	if f.Risk < algo.RiskMedium || !strings.Contains(f.Detail, "header refused") || f.Advice == "" {
		t.Fatalf("risk %v, detail %q, advice %q", f.Risk, f.Detail, f.Advice)
	}
}

// QA SCAN-9: certificates on curves Go does not parse are named from their
// public key, in PEM and DER, not dropped.
func TestCertificatesOnUnsupportedCurves(t *testing.T) {
	for file, want := range map[string]string{
		"secp256k1-cert.pem":       "ECDSA-secp256k1",
		"secp256k1-cert.der":       "ECDSA-secp256k1",
		"brainpoolP256r1-cert.pem": "ECDSA-brainpoolP256r1",
		"brainpoolP256r1-cert.der": "ECDSA-brainpoolP256r1",
	} {
		data, err := os.ReadFile(filepath.Join("testdata", "curves", file))
		if err != nil {
			t.Fatal(err)
		}
		f := Detect(file, data, Options{})
		if f == nil || f.Format != FormatCertificate || len(f.Algorithms) == 0 || f.Algorithms[0].Name != want || !f.QuantumVulnerable {
			t.Errorf("%s: %+v", file, f)
		}
	}
}

// QA SCAN-10: private keys Go does not parse are named from their
// algorithm identifier and marked quantum-vulnerable. The keys are built
// here from random bytes: their structure is all the detector reads.
func TestPrivateKeysGoDoesNotParse(t *testing.T) {
	rnd := func(n int) []byte { b := make([]byte, n); rand.Read(b); return b }
	oid := func(s ...int) asn1.ObjectIdentifier { return asn1.ObjectIdentifier(s) }
	ecPub := oid(1, 2, 840, 10045, 2, 1)
	k1 := oid(1, 3, 132, 0, 10)
	pkcs8 := func(alg asn1.ObjectIdentifier, params any, key []byte) []byte {
		ai := pkix.AlgorithmIdentifier{Algorithm: alg}
		if params != nil {
			p, _ := asn1.Marshal(params)
			ai.Parameters = asn1.RawValue{FullBytes: p}
		}
		der, err := asn1.Marshal(struct {
			Version   int
			Algorithm pkix.AlgorithmIdentifier
			Key       []byte
		}{0, ai, key})
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	sec1, _ := asn1.Marshal(struct {
		Version int
		Key     []byte
		Curve   asn1.ObjectIdentifier `asn1:"explicit,tag:0"`
	}{1, rnd(32), k1})
	for name, c := range map[string]struct {
		typ  string
		der  []byte
		want string
	}{
		"secp256k1 SEC1":   {"EC PRIVATE KEY", sec1, "EC secp256k1 private key (ECDH or ECDSA)"},
		"secp256k1 PKCS#8": {"PRIVATE KEY", pkcs8(ecPub, k1, rnd(40)), "EC secp256k1 private key (ECDH or ECDSA)"},
		"Ed448":            {"PRIVATE KEY", pkcs8(oid(1, 3, 101, 113), nil, rnd(59)), "Ed448"},
		"X448":             {"PRIVATE KEY", pkcs8(oid(1, 3, 101, 111), nil, rnd(58)), "X448"},
		"DSA":              {"PRIVATE KEY", pkcs8(oid(1, 2, 840, 10040, 4, 1), nil, rnd(24)), "DSA"},
	} {
		data := pem.EncodeToMemory(&pem.Block{Type: c.typ, Bytes: c.der})
		f := Detect("k.pem", data, Options{})
		if f == nil || len(f.Algorithms) == 0 || f.Algorithms[0].Name != c.want || !f.QuantumVulnerable {
			t.Errorf("%s: %+v", name, f)
		}
	}
}

// QA SCAN-6: a private-key PEM block whose body is no DER structure (a
// documentation placeholder) is not a key.
func TestPlaceholderPEMIsNotAKey(t *testing.T) {
	for _, body := range []string{"REDACTED", "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX", "..."} {
		doc := "Put your key here:\n\n```\n-----BEGIN PRIVATE KEY-----\n" + body + "\n-----END PRIVATE KEY-----\n```\n"
		if f := Detect("README.md", []byte(doc), Options{}); f != nil && len(f.Algorithms)+len(f.details) > 0 {
			t.Errorf("%q: %+v", body, f)
		}
	}
}

// QA SCAN-12, SCAN-19: SSH keys only sign, so RSA ones rate like ECDSA and
// Ed25519 and carry their size; a FIDO sk- file is a handle, named by its
// curve, and not an unencrypted private key.
func TestSSHKeysAreSigningKeys(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	blk, err := ssh.MarshalPrivateKey(rk, "")
	if err != nil {
		t.Fatal(err)
	}
	f := Detect("id_rsa", pem.EncodeToMemory(blk), Options{SecrecyYears: 25}).finalize(Options{SecrecyYears: 25})
	if len(f.Algorithms) == 0 || f.Algorithms[0].Name != "RSA-2048" || f.Algorithms[0].Kind != algo.Signature || f.Risk != algo.RiskHigh {
		t.Errorf("ssh-rsa: %+v risk %v", f.Algorithms, f.Risk)
	}
	// An sk-ecdsa key file, built by hand: the key type and the
	// unencrypted marker are all the detector reads.
	str := func(b []byte) []byte { return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...) }
	typ := []byte("sk-ecdsa-sha2-nistp256@openssh.com")
	body := append([]byte("openssh-key-v1\x00"), str([]byte("none"))...)
	body = append(body, str([]byte("none"))...)
	body = append(body, str(nil)...)
	body = binary.BigEndian.AppendUint32(body, 1)
	body = append(body, str(append(str(typ), str([]byte("nistp256"))...))...)
	sk := Detect("id_ecdsa_sk", pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: body}), Options{})
	if sk == nil || len(sk.Algorithms) == 0 || sk.Algorithms[0].Name != "ECDSA-P256" || sk.Labels["key_unencrypted"] != "" {
		t.Errorf("sk-ecdsa: %+v", sk)
	}
}

// QA SCAN-12: an RSA certificate limited to signing rates as a signature
// key; one that may encrypt keeps the long-secrecy rating.
func TestRSACertificateRatedByKeyUsage(t *testing.T) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	for ku, want := range map[x509.KeyUsage]algo.Risk{
		x509.KeyUsageDigitalSignature:                                algo.RiskHigh,
		x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment: algo.RiskCritical,
		0: algo.RiskCritical,
	} {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"}, NotAfter: time.Now().Add(time.Hour), KeyUsage: ku}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
		f := Detect("c.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), Options{}).finalize(Options{SecrecyYears: 25})
		if f.Risk != want {
			t.Errorf("key usage %b: %v, want %v", ku, f.Risk, want)
		}
	}
}

// QA SCAN-2: public keys in DER and PKCS#1 PEM, post-quantum private keys
// in the DER forms Go does not parse, and DER encrypted PKCS#8 are found.
func TestKeyEncodingsGoDoesNotParse(t *testing.T) {
	for file, want := range map[string]string{
		"mlkem768-pub.der":      "ML-KEM-768",
		"mldsa65-pub.der":       "ML-DSA-65",
		"rsa2048-pub.der":       "RSA-2048",
		"rsa2048-pub-pkcs1.pem": "RSA-2048",
	} {
		data, err := os.ReadFile(filepath.Join("testdata", "pq", file))
		if err != nil {
			t.Fatal(err)
		}
		f := Detect(file, data, Options{})
		if f == nil || f.Format != FormatPublicKey || len(f.Algorithms) == 0 || f.Algorithms[0].Name != want {
			t.Errorf("%s: %+v", file, f)
		}
	}
	pkcs8 := func(oid asn1.ObjectIdentifier, key []byte) []byte {
		der, _ := asn1.Marshal(struct {
			Version   int
			Algorithm pkix.AlgorithmIdentifier
			Key       []byte
		}{0, pkix.AlgorithmIdentifier{Algorithm: oid}, key})
		return der
	}
	rnd := func(n int) []byte { b := make([]byte, n); rand.Read(b); return b }
	for name, c := range map[string]struct {
		der  []byte
		want string
	}{
		"mlkem768 expanded": {pkcs8(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}, rnd(2400)), "ML-KEM-768"},
		"mldsa65 expanded":  {pkcs8(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}, rnd(4032)), "ML-DSA-65"},
	} {
		f := Detect("k.der", c.der, Options{})
		if f == nil || f.Format != FormatPrivateKey || len(f.Algorithms) == 0 || f.Algorithms[0].Name != c.want {
			t.Errorf("%s: %+v", name, f)
		}
	}
	enc, _ := asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		Data      []byte
	}{pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}, Parameters: asn1.NullRawValue}, rnd(1200)})
	if f := Detect("k.der", enc, Options{}); f == nil || f.Format != FormatPrivateKey {
		t.Errorf("DER encrypted PKCS#8: %+v", f)
	}
}

func TestIsTestPath(t *testing.T) {
	for p, want := range map[string]bool{
		"pkg/rsa/rsa_test.go": true, "src/test/java/A.java": true, "web/__tests__/x.ts": true, "a/b.spec.ts": true,
		"testdata/key.pem": true, "fixtures/k.pem": true, "src/main/java/A.java": false, "cmd/server/main.go": false,
		"latest/notes.md": false, `C:\repo\test\k.pem`: true, "src/TestSslUtils.java": true, "a/RsaTest.java": true,
		"contest/main.go": false, "attestation/rsa.go": false,
	} {
		if IsTestPath(p) != want {
			t.Errorf("%s: %v", p, !want)
		}
	}
}
