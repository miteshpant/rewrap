// Package scanbench builds the labelled corpus for the scanner's detection
// benchmark (docs/benchmark.md): real files in every format Rewrap reads,
// produced by the libraries and tools that write them in practice, plus
// look-alikes that must not be flagged. Every sample's label is decided when
// it is written, never by running the scanner.
package scanbench

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"hash/crc32"
	"io"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf16"

	"filippo.io/age"
	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"golang.org/x/crypto/ssh"

	"github.com/miteshpant/rewrap/pkg/kem"
	"github.com/miteshpant/rewrap/pkg/rwp"
)

// Sample is one labelled file in the corpus.
type Sample struct {
	Path     string `json:"path"`     // relative to the corpus root
	Category string `json:"category"` // keys, certificates, keystores, encrypted files, archives, source code, look-alikes
	// Positive samples must be reported with this format.
	Format string `json:"format,omitempty"`
	// QuantumVulnerable is the expected verdict for a positive sample.
	QuantumVulnerable bool   `json:"quantum_vulnerable"`
	Note              string `json:"note"`
	// Negative samples must not be reported at all.
	Negative bool `json:"negative,omitempty"`
	// Algorithms, when set, must all be named in the finding (key sizes,
	// curves, modes) for the verdict to count as correct.
	Algorithms []string `json:"algorithms,omitempty"`
}

// Formats, as Rewrap names them (pkg/scan).
const (
	fPrivateKey = "Private key"
	fPublicKey  = "Public key"
	fSSHKey     = "OpenSSH private key"
	fCert       = "X.509 certificate"
	fOpenPGP    = "OpenPGP message"
	fPGPKey     = "OpenPGP key"
	fAge        = "age"
	fJWE        = "JWE"
	fCMS        = "CMS/S-MIME enveloped data"
	fOpenSSL    = "OpenSSL enc"
	fZip        = "Encrypted ZIP"
	fJKS        = "Java keystore"
	fPKCS12     = "PKCS#12 keystore"
	fRWP        = "RWP"
	fCode       = "Source code"
)

type gen struct {
	dir     string
	samples []Sample
	err     error
}

func (g *gen) write(rel string, data []byte, s Sample) {
	if g.err != nil {
		return
	}
	p := filepath.Join(g.dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		g.err = err
		return
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		g.err = err
		return
	}
	s.Path = rel
	g.samples = append(g.samples, s)
}

func (g *gen) pos(cat, rel, format string, qv bool, note string, data []byte) {
	g.write(rel, data, Sample{Category: cat, Format: format, QuantumVulnerable: qv, Note: note})
}

func (g *gen) neg(cat, rel, note string, data []byte) {
	g.write(rel, data, Sample{Category: cat, Negative: true, Note: note})
}

func (g *gen) check(err error) {
	if g.err == nil && err != nil {
		g.err = err
	}
}

// Generate writes the corpus under dir and returns its labels. It needs the
// openssl command (OpenSSL 3, not LibreSSL) for the samples that OpenSSL
// itself writes in practice: CMS, PKCS#12 and `openssl enc`.
func Generate(dir string) ([]Sample, error) {
	if err := requireOpenSSL(); err != nil {
		return nil, err
	}
	g := &gen{dir: dir}
	rsa2048 := mustRSA(g, 2048)
	rsa3072 := mustRSA(g, 3072)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)

	g.keys(rsa2048, p256, p384, edPriv)
	g.certificates(rsa2048, p256, rsa3072)
	g.keystores(rsa2048)
	g.encryptedFiles(rsa2048, rsa3072)
	g.archives(rsa2048)
	g.sourceCode()
	g.negatives()
	if g.err != nil {
		return nil, g.err
	}
	sort.Slice(g.samples, func(i, j int) bool { return g.samples[i].Path < g.samples[j].Path })
	return g.samples, nil
}

// WriteLabels writes labels.json next to the corpus, for other scanners.
func WriteLabels(dir string, samples []Sample) error {
	b, err := json.MarshalIndent(samples, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "labels.json"), append(b, '\n'), 0o644)
}

func mustRSA(g *gen, bits int) *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, bits)
	g.check(err)
	return k
}

func pemBytes(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

func (g *gen) keys(rsa2048 *rsa.PrivateKey, p256, p384 *ecdsa.PrivateKey, ed ed25519.PrivateKey) {
	const c = "keys"
	g.pos(c, "keys/rsa-pkcs1.pem", fPrivateKey, true, "RSA-2048, PKCS#1 PEM",
		pemBytes("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsa2048)))
	pk8, err := x509.MarshalPKCS8PrivateKey(rsa2048)
	g.check(err)
	g.pos(c, "keys/rsa-pkcs8.key", fPrivateKey, true, "RSA-2048, PKCS#8 PEM", pemBytes("PRIVATE KEY", pk8))
	g.pos(c, "keys/rsa-pkcs8.der", fPrivateKey, true, "RSA-2048, PKCS#8 DER", pk8)
	sec1, err := x509.MarshalECPrivateKey(p256)
	g.check(err)
	g.pos(c, "keys/ec-p256-sec1.pem", fPrivateKey, true, "EC P-256, SEC 1 PEM", pemBytes("EC PRIVATE KEY", sec1))
	ec8, err := x509.MarshalPKCS8PrivateKey(p384)
	g.check(err)
	g.pos(c, "keys/ec-p384-pkcs8.pem", fPrivateKey, true, "EC P-384, PKCS#8 PEM", pemBytes("PRIVATE KEY", ec8))
	ed8, err := x509.MarshalPKCS8PrivateKey(ed)
	g.check(err)
	g.pos(c, "keys/ed25519-pkcs8.pem", fPrivateKey, true, "Ed25519, PKCS#8 PEM", pemBytes("PRIVATE KEY", ed8))
	blk, err := ssh.MarshalPrivateKey(ed, "deploy@ci")
	g.check(err)
	g.pos(c, "keys/id_ed25519", fSSHKey, true, "OpenSSH Ed25519 private key", pem.EncodeToMemory(blk))
	blk, err = ssh.MarshalPrivateKey(rsa2048, "backup@host")
	g.check(err)
	g.pos(c, "keys/id_rsa", fSSHKey, true, "OpenSSH RSA private key", pem.EncodeToMemory(blk))
	pub, err := x509.MarshalPKIXPublicKey(&rsa2048.PublicKey)
	g.check(err)
	g.pos(c, "keys/rsa-public.pem", fPublicKey, true, "RSA-2048 public key, SPKI PEM", pemBytes("PUBLIC KEY", pub))
	// A key pasted into an application config file.
	cfg := "server:\n  port: 8443\n  tls:\n    key: |\n" + indent(string(pemBytes("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsa2048))), "      ") + "database:\n  host: db.internal\n"
	g.pos(c, "keys/app-config.yaml", fPrivateKey, true, "RSA private key embedded in YAML config", []byte(cfg))
	env := "DB_HOST=db.internal\nSIGNING_KEY=\"" + strings.ReplaceAll(string(pemBytes("EC PRIVATE KEY", sec1)), "\n", "\\n") + "\"\n"
	g.pos(c, "keys/service.env", fPrivateKey, true, "EC private key in a .env file, newlines escaped", []byte(env))

	// OpenPGP keys.
	ent, err := openpgp.NewEntity("Ops", "bench", "ops@example.com", &packet.Config{Algorithm: packet.PubKeyAlgoRSA, RSABits: 2048})
	g.check(err)
	if err == nil {
		var buf bytes.Buffer
		w, _ := armor.Encode(&buf, openpgp.PublicKeyType, nil)
		g.check(ent.Serialize(w))
		w.Close()
		g.pos(c, "keys/ops-public.asc", fPGPKey, true, "OpenPGP RSA-2048 public key, armored", buf.Bytes())
	}
}

func indent(s, pre string) string {
	var b strings.Builder
	for _, l := range strings.SplitAfter(s, "\n") {
		if l != "" {
			b.WriteString(pre + l)
		}
	}
	return b.String()
}

func cert(g *gen, key any, pub any, cn string, notAfter time.Time) []byte {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    notAfter.AddDate(-1, 0, 0),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	g.check(err)
	return der
}

func (g *gen) certificates(rsa2048 *rsa.PrivateKey, p256 *ecdsa.PrivateKey, rsa3072 *rsa.PrivateKey) {
	const c = "certificates"
	year := time.Now().AddDate(1, 0, 0)
	rc := cert(g, rsa2048, &rsa2048.PublicKey, "www.example.com", year)
	g.pos(c, "certs/www.example.com.crt", fCert, true, "RSA-2048 server certificate, PEM", pemBytes("CERTIFICATE", rc))
	ec := cert(g, p256, &p256.PublicKey, "api.example.com", year)
	g.pos(c, "certs/api.example.com.pem", fCert, true, "ECDSA P-256 certificate, PEM", pemBytes("CERTIFICATE", ec))
	g.pos(c, "certs/legacy.cer", fCert, true, "RSA-2048 certificate, DER", rc)
	old := cert(g, rsa3072, &rsa3072.PublicKey, "old.example.com", time.Now().AddDate(0, -3, 0))
	g.pos(c, "certs/expired.crt", fCert, true, "expired RSA-3072 certificate", pemBytes("CERTIFICATE", old))
	chain := append(pemBytes("CERTIFICATE", ec), pemBytes("CERTIFICATE", rc)...)
	g.pos(c, "certs/chain.pem", fCert, true, "two-certificate bundle", chain)
}

func (g *gen) keystores(rsa2048 *rsa.PrivateKey) {
	const c = "keystores"
	dir := g.tmp()
	defer os.RemoveAll(dir)
	key := filepath.Join(dir, "key.pem")
	crt := filepath.Join(dir, "cert.pem")
	rc := cert(g, rsa2048, &rsa2048.PublicKey, "keystore.example.com", time.Now().AddDate(1, 0, 0))
	g.check(os.WriteFile(key, pemBytes("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsa2048)), 0o600))
	g.check(os.WriteFile(crt, pemBytes("CERTIFICATE", rc), 0o600))
	p12 := filepath.Join(dir, "out.p12")
	g.openssl("pkcs12", "-export", "-inkey", key, "-in", crt, "-out", p12, "-passout", "pass:changeit", "-name", "server")
	g.pos(c, "keystores/server.p12", fPKCS12, true, "PKCS#12 with an RSA key, written by openssl pkcs12 -export", g.read(p12))
	g.check(os.Rename(p12, p12+".bin"))
	g.pos(c, "keystores/server-keystore", fPKCS12, true, "the same PKCS#12, no file extension", g.read(p12+".bin"))
	g.pos(c, "keystores/truststore.jks", fJKS, true, "Java keystore (JKS) holding an RSA certificate", jks(rc, "changeit"))
}

// jks writes a Java keystore with one trusted certificate, as keytool does.
func jks(certDER []byte, password string) []byte {
	var b bytes.Buffer
	u32 := func(v uint32) { binary.Write(&b, binary.BigEndian, v) }
	str := func(s string) { binary.Write(&b, binary.BigEndian, uint16(len(s))); b.WriteString(s) }
	u32(0xFEEDFEED)
	u32(2) // version
	u32(1) // entries
	u32(2) // trusted certificate entry
	str("server")
	binary.Write(&b, binary.BigEndian, uint64(time.Now().UnixMilli()))
	str("X.509")
	u32(uint32(len(certDER)))
	b.Write(certDER)
	// Integrity check: SHA-1 over the UTF-16BE password, "Mighty Aphrodite"
	// and the keystore.
	h := sha1.New()
	for _, r := range utf16.Encode([]rune(password)) {
		h.Write([]byte{byte(r >> 8), byte(r)})
	}
	h.Write([]byte("Mighty Aphrodite"))
	h.Write(b.Bytes())
	b.Write(h.Sum(nil))
	return b.Bytes()
}

func (g *gen) encryptedFiles(rsa2048, rsa3072 *rsa.PrivateKey) {
	const c = "encrypted files"
	// OpenPGP.
	ent, err := openpgp.NewEntity("Archive", "bench", "archive@example.com", &packet.Config{Algorithm: packet.PubKeyAlgoRSA, RSABits: 3072})
	g.check(err)
	if err == nil {
		var buf bytes.Buffer
		w, err := openpgp.Encrypt(&buf, []*openpgp.Entity{ent}, nil, nil, nil)
		g.check(err)
		io.WriteString(w, "quarterly ledger\n")
		w.Close()
		g.pos(c, "encrypted/ledger.tar.gpg", fOpenPGP, true, "OpenPGP, binary, to an RSA-3072 key", buf.Bytes())
		var abuf bytes.Buffer
		aw, _ := armor.Encode(&abuf, "PGP MESSAGE", nil)
		w, err = openpgp.Encrypt(aw, []*openpgp.Entity{ent}, nil, nil, nil)
		g.check(err)
		io.WriteString(w, "board minutes\n")
		w.Close()
		aw.Close()
		g.pos(c, "encrypted/minutes.txt.asc", fOpenPGP, true, "OpenPGP, armored, to an RSA-3072 key", abuf.Bytes())
	}
	var sbuf bytes.Buffer
	w, err := openpgp.SymmetricallyEncrypt(&sbuf, []byte("correct horse"), nil, &packet.Config{DefaultCipher: packet.CipherAES256})
	g.check(err)
	io.WriteString(w, "passphrase only\n")
	w.Close()
	g.pos(c, "encrypted/notes.gpg", fOpenPGP, false, "OpenPGP, passphrase only (AES-256): no public-key step", sbuf.Bytes())

	// age.
	x, err := age.GenerateX25519Identity()
	g.check(err)
	g.pos(c, "encrypted/backup.tar.age", fAge, true, "age to an X25519 recipient", ageEncrypt(g, x.Recipient()))
	sr, err := age.NewScryptRecipient("correct horse battery staple")
	g.check(err)
	sr.SetWorkFactor(10)
	g.pos(c, "encrypted/secrets.age", fAge, false, "age with a passphrase (scrypt)", ageEncrypt(g, sr))
	hy, err := age.GenerateHybridIdentity()
	g.check(err)
	g.pos(c, "encrypted/pq-backup.age", fAge, false, "age to an ML-KEM-768 + X25519 hybrid recipient", ageEncrypt(g, hy.Recipient()))

	// CMS / S-MIME, written by openssl cms.
	dir := g.tmp()
	defer os.RemoveAll(dir)
	crtFile := filepath.Join(dir, "rcpt.pem")
	g.check(os.WriteFile(crtFile, pemBytes("CERTIFICATE", cert(g, rsa2048, &rsa2048.PublicKey, "mail.example.com", time.Now().AddDate(1, 0, 0))), 0o600))
	msg := filepath.Join(dir, "msg.txt")
	g.check(os.WriteFile(msg, []byte("Subject: payroll\n\nconfidential\n"), 0o600))
	out := filepath.Join(dir, "msg.p7m")
	g.openssl("cms", "-encrypt", "-in", msg, "-out", out, "-outform", "DER", "-aes256", crtFile)
	g.pos(c, "encrypted/payroll.p7m", fCMS, true, "CMS EnvelopedData, RSA key transport, DER (openssl cms)", g.read(out))
	g.openssl("cms", "-encrypt", "-in", msg, "-out", out, "-outform", "SMIME", "-aes256", crtFile)
	g.pos(c, "encrypted/payroll.eml", fCMS, true, "S/MIME email, RSA key transport (openssl cms)", g.read(out))

	// openssl enc.
	plain := filepath.Join(dir, "plain.csv")
	g.check(os.WriteFile(plain, []byte("id,salary\n1,100\n"), 0o600))
	enc := filepath.Join(dir, "plain.enc")
	g.openssl("enc", "-aes-256-cbc", "-pbkdf2", "-salt", "-in", plain, "-out", enc, "-pass", "pass:hunter2")
	g.pos(c, "encrypted/payroll.csv.enc", fOpenSSL, false, "openssl enc -aes-256-cbc -pbkdf2 (password only)", g.read(enc))

	// JWE compact serialization.
	g.pos(c, "encrypted/session.jwe", fJWE, true, "JWE RSA-OAEP-256 + A256GCM", jweRSA(g, &rsa2048.PublicKey))
	g.pos(c, "encrypted/config.jwe", fJWE, false, "JWE dir + A256GCM (shared symmetric key)", jweDir(g))

	// Encrypted ZIP.
	g.pos(c, "encrypted/customers.zip", fZip, false, "ZIP with ZipCrypto (password; weak, not quantum)", zipCrypto(g, "customers.csv", []byte("id,name\n1,Ada\n"), "secret"))
	g.pos(c, "encrypted/hr.zip", fZip, false, "ZIP with WinZip AES-256 (password)", zipAES(g, "hr.csv", []byte("id,grade\n1,7\n"), "secret"))

	// RWP.
	g.pos(c, "encrypted/legacy.rwp", fRWP, true, "RWP to a classical X25519 key", rwpFile(g, "legacy-x25519", kem.X25519{}))
	g.pos(c, "encrypted/hybrid.rwp", fRWP, false, "RWP to an ML-KEM-768 + X25519 hybrid key", rwpFile(g, "pq-hybrid", kem.HybridX25519MLKEM768{}))
}

func ageEncrypt(g *gen, r age.Recipient) []byte {
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, r)
	g.check(err)
	if err != nil {
		return nil
	}
	io.WriteString(w, "backup contents\n")
	g.check(w.Close())
	return buf.Bytes()
}

func rwpFile(g *gen, policy string, scheme kem.Scheme) []byte {
	pub, _, err := scheme.GenerateKey(rand.Reader)
	g.check(err)
	var buf bytes.Buffer
	g.check(rwp.Encrypt(&buf, strings.NewReader("records"), rwp.EncryptOptions{Policy: policy,
		Recipients: []rwp.Wrapper{&rwp.KEMRecipient{Scheme: scheme, KID: "rk_bench", Public: pub}}}))
	return buf.Bytes()
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func jweGCM(g *gen, header string, cek []byte, encKey []byte) []byte {
	block, err := aes.NewCipher(cek)
	g.check(err)
	gcm, _ := cipher.NewGCM(block)
	iv := make([]byte, 12)
	rand.Read(iv)
	h := b64([]byte(header))
	sealed := gcm.Seal(nil, iv, []byte(`{"sub":"alice"}`), []byte(h))
	ct, tag := sealed[:len(sealed)-16], sealed[len(sealed)-16:]
	return []byte(strings.Join([]string{h, b64(encKey), b64(iv), b64(ct), b64(tag)}, "."))
}

func jweRSA(g *gen, pub *rsa.PublicKey) []byte {
	cek := make([]byte, 32)
	rand.Read(cek)
	ek, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, cek, nil)
	g.check(err)
	return jweGCM(g, `{"alg":"RSA-OAEP-256","enc":"A256GCM","kid":"2026-01"}`, cek, ek)
}

func jweDir(g *gen) []byte {
	cek := make([]byte, 32)
	rand.Read(cek)
	return jweGCM(g, `{"alg":"dir","enc":"A256GCM"}`, cek, nil)
}

// zipCrypto writes a one-entry ZIP encrypted with the traditional PKWARE
// cipher, as `zip -e` does.
func zipCrypto(g *gen, name string, data []byte, password string) []byte {
	k := [3]uint32{0x12345678, 0x23456789, 0x34567890}
	update := func(c byte) {
		k[0] = crc32.Update(k[0]^0xffffffff, crc32.IEEETable, []byte{c}) ^ 0xffffffff
		k[1] = (k[1]+(k[0]&0xff))*134775813 + 1
		k[2] = crc32.Update(k[2]^0xffffffff, crc32.IEEETable, []byte{byte(k[1] >> 24)}) ^ 0xffffffff
	}
	for i := 0; i < len(password); i++ {
		update(password[i])
	}
	crc := crc32.ChecksumIEEE(data)
	head := make([]byte, 12)
	rand.Read(head)
	head[11] = byte(crc >> 24)
	plain := append(head, data...)
	enc := make([]byte, len(plain))
	for i, p := range plain {
		t := uint16(k[2] | 2)
		enc[i] = p ^ byte((uint32(t)*uint32(t^1))>>8)
		update(p)
	}
	return rawZip(g, &zip.FileHeader{Name: name, Method: zip.Store, Flags: 1, CRC32: crc,
		CompressedSize64: uint64(len(enc)), UncompressedSize64: uint64(len(data))}, enc)
}

// zipAES writes a one-entry ZIP in the WinZip AE-2 format (AES-256).
func zipAES(g *gen, name string, data []byte, password string) []byte {
	return zipAESBits(g, name, data, password, 256)
}

// zipAESBits writes WinZip AE-2 with a 128- or 256-bit AES key.
func zipAESBits(g *gen, name string, data []byte, password string, bits int) []byte {
	kl, strength := 32, byte(3)
	if bits == 128 {
		kl, strength = 16, 1
	}
	salt := make([]byte, kl/2)
	rand.Read(salt)
	// WinZip AE-2 fixes PBKDF2-HMAC-SHA1 with 1000 iterations; this writes
	// that format, it does not protect anything.
	km, err := pbkdf2.Key(sha1.New, password, salt, 1000, 2*kl+2) //rewrap:ignore go-weak-kdf the WinZip AES format requires it
	g.check(err)
	if err != nil {
		return nil
	}
	block, _ := aes.NewCipher(km[:kl])
	enc := make([]byte, len(data))
	var ctr [16]byte
	for i := 0; i < len(data); i += 16 {
		binary.LittleEndian.PutUint64(ctr[:], uint64(i/16+1))
		var ks [16]byte
		block.Encrypt(ks[:], ctr[:])
		for j := 0; j < 16 && i+j < len(data); j++ {
			enc[i+j] = data[i+j] ^ ks[j]
		}
	}
	mac := hmac.New(sha1.New, km[kl:2*kl])
	mac.Write(enc)
	body := append(append(append(salt, km[2*kl:2*kl+2]...), enc...), mac.Sum(nil)[:10]...)
	extra := []byte{0x01, 0x99, 7, 0, 2, 0, 'A', 'E', strength, 0, 0} // AE-2, AES-128 or 256, stored
	return rawZip(g, &zip.FileHeader{Name: name, Method: 99, Flags: 1, Extra: extra,
		CompressedSize64: uint64(len(body)), UncompressedSize64: uint64(len(data))}, body)
}

func rawZip(g *gen, fh *zip.FileHeader, body []byte) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.CreateRaw(fh)
	g.check(err)
	if err == nil {
		w.Write(body)
	}
	g.check(zw.Close())
	return buf.Bytes()
}

func (g *gen) archives(rsa2048 *rsa.PrivateKey) {
	const c = "archives"
	key := pemBytes("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsa2048))
	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	w, _ := zw.Create("readme.txt")
	io.WriteString(w, "deploy bundle\n")
	w, _ = zw.Create("secrets/server.key")
	w.Write(key)
	g.check(zw.Close())
	g.pos(c, "archives/deploy-bundle.zip", fPrivateKey, true, "RSA key inside a ZIP", zb.Bytes())

	var tb bytes.Buffer
	gz := gzip.NewWriter(&tb)
	tw := tar.NewWriter(gz)
	for _, f := range []struct {
		name string
		data []byte
	}{{"etc/app.conf", []byte("port=443\n")}, {"etc/tls/server.key", key}} {
		tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o600, Size: int64(len(f.data)), Typeflag: tar.TypeReg})
		tw.Write(f.data)
	}
	tw.Close()
	gz.Close()
	g.pos(c, "archives/etc-backup.tar.gz", fPrivateKey, true, "RSA key inside a .tar.gz", tb.Bytes())

	// A ZIP inside a ZIP.
	var outer bytes.Buffer
	ow := zip.NewWriter(&outer)
	w, _ = ow.Create("bundle/deploy-bundle.zip")
	w.Write(zb.Bytes())
	g.check(ow.Close())
	g.pos(c, "archives/release.zip", fPrivateKey, true, "RSA key two ZIP levels deep", outer.Bytes())
}

// Source code: one positive per language, written the way the language's
// main crypto library is used. Each file has exactly one call site that
// creates or uses quantum-vulnerable public-key cryptography.
var sourcePositives = []struct{ path, note, code string }{
	{"src/go/sign.go", "Go: rsa.GenerateKey", "package sign\n\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n\nfunc NewKey() (*rsa.PrivateKey, error) {\n\treturn rsa.GenerateKey(rand.Reader, 2048)\n}\n"},
	{"src/python/keys.py", "Python (cryptography): rsa.generate_private_key", "from cryptography.hazmat.primitives.asymmetric import rsa\n\n\ndef new_key():\n    return rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"},
	{"src/java/Keys.java", "Java (JCA): KeyPairGenerator RSA", "import java.security.KeyPair;\nimport java.security.KeyPairGenerator;\n\npublic class Keys {\n    public static KeyPair create() throws Exception {\n        KeyPairGenerator kpg = KeyPairGenerator.getInstance(\"RSA\");\n        kpg.initialize(2048);\n        return kpg.generateKeyPair();\n    }\n}\n"},
	{"src/kotlin/Keys.kt", "Kotlin (JCA): KeyPairGenerator EC", "import java.security.KeyPairGenerator\n\nfun create() = KeyPairGenerator.getInstance(\"EC\").apply { initialize(256) }.generateKeyPair()\n"},
	{"src/js/keys.js", "Node.js: crypto.generateKeyPairSync rsa", "const crypto = require('crypto');\n\nfunction newKey() {\n  return crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n}\n\nmodule.exports = { newKey };\n"},
	{"src/ts/sign.ts", "TypeScript (WebCrypto): ECDSA P-256", "export async function newKey(): Promise<CryptoKeyPair> {\n  return crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);\n}\n"},
	{"src/csharp/Keys.cs", "C#: RSA.Create", "using System.Security.Cryptography;\n\npublic static class Keys\n{\n    public static RSA Create() => RSA.Create(2048);\n}\n"},
	{"src/rust/keys.rs", "Rust (rsa crate): RsaPrivateKey::new", "use rsa::RsaPrivateKey;\n\npub fn new_key() -> RsaPrivateKey {\n    let mut rng = rand::thread_rng();\n    RsaPrivateKey::new(&mut rng, 2048).expect(\"key\")\n}\n"},
	{"src/c/keys.c", "C (OpenSSL 3): EVP_RSA_gen", "#include <openssl/evp.h>\n#include <openssl/rsa.h>\n\nEVP_PKEY *new_key(void) {\n    return EVP_RSA_gen(2048);\n}\n"},
	{"src/php/keys.php", "PHP: openssl_pkey_new RSA", "<?php\nfunction new_key() {\n    return openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);\n}\n"},
	{"src/ruby/keys.rb", "Ruby: OpenSSL::PKey::RSA.new", "require 'openssl'\n\ndef new_key\n  OpenSSL::PKey::RSA.new(2048)\nend\n"},
	{"src/swift/Keys.swift", "Swift (CryptoKit): P256.Signing", "import CryptoKit\n\nfunc newKey() -> P256.Signing.PrivateKey {\n    return P256.Signing.PrivateKey()\n}\n"},
}

// Code that must not be reported: no cryptographic API call, but words and
// identifiers a naive pattern match would trip on.
var sourceNegatives = []struct{ path, note, code string }{
	{"src/go/parse.go", "Go: identifiers containing rsa/ec/dsa, no crypto", "package parse\n\n// parseArgs reads the arguments; the persa and ecdsaLike names are unrelated.\nfunc parseArgs(args []string) map[string]string {\n\tpersa := map[string]string{}\n\tecdsaLike := len(args)\n\t_ = ecdsaLike\n\treturn persa\n}\n"},
	{"src/python/docs.py", "Python: crypto words in comments and strings only", "# This module will migrate away from RSA once ML-KEM support lands.\nHELP = \"Run with --no-rsa to skip legacy checks\"\n\n\ndef help_text():\n    return HELP\n"},
	{"src/java/Config.java", "Java: a field called rsaEnabled, no crypto call", "public class Config {\n    private boolean rsaEnabled = false;\n    public boolean isRsaEnabled() { return rsaEnabled; }\n}\n"},
	{"src/js/format.js", "JavaScript: 'aes' and 'rsa' inside unrelated words", "// Format persaonal and aesthetic preferences.\nfunction format(prefs) {\n  return Object.keys(prefs).map((k) => `${k}=${prefs[k]}`).join('&');\n}\nmodule.exports = { format };\n"},
	{"src/c/hash.c", "C: SHA-256 only (not quantum-vulnerable)", "#include <openssl/sha.h>\n\nvoid digest(const unsigned char *in, size_t n, unsigned char out[32]) {\n    SHA256(in, n, out);\n}\n"},
}

// Post-quantum code is inventoried too, as not quantum-vulnerable.
var sourcePostQuantum = []struct{ path, note, code string }{
	{"src/ts/mlkem.ts", "TypeScript: ML-KEM-768 (@noble/post-quantum)", "import { ml_kem768 } from '@noble/post-quantum/ml-kem';\n\nexport function newKeys() {\n  return ml_kem768.keygen();\n}\n"},
	{"src/go/mlkem.go", "Go: crypto/mlkem", "package kex\n\nimport \"crypto/mlkem\"\n\nfunc NewKey() (*mlkem.DecapsulationKey768, error) {\n\treturn mlkem.GenerateKey768()\n}\n"},
}

// Harder source code: sizes, curves and modes read from arguments and
// constants, aliased imports, and crypto calls that appear only in
// comments, docstrings and string literals (which must not be reported).
var sourceHarder = []struct {
	path, note, code string
	qv               bool
	algs             []string
}{
	{"src/hard/go/alias_const.go", "Go: aliased import, key size from a constant", "package keys\n\nimport (\n\tcr \"crypto/rand\"\n\tr \"crypto/rsa\"\n)\n\nconst legacyBits = 1024\n\nfunc Legacy() (*r.PrivateKey, error) { return r.GenerateKey(cr.Reader, legacyBits) }\n", true, []string{"RSA-1024"}},
	{"src/hard/go/curve.go", "Go: curve from the argument", "package keys\n\nimport (\n\t\"crypto/ecdsa\"\n\t\"crypto/elliptic\"\n\t\"crypto/rand\"\n)\n\nfunc Device() (*ecdsa.PrivateKey, error) { return ecdsa.GenerateKey(elliptic.P224(), rand.Reader) }\n", true, []string{"ECDSA-P224"}},
	{"src/hard/python/alias_const.py", "Python (PyCryptodome): aliased import, size from a constant", "from Crypto.PublicKey import RSA as R\n\nKEY_BITS = 1024\n\n\ndef make():\n    return R.generate(KEY_BITS)\n", true, []string{"RSA-1024"}},
	{"src/hard/python/curve.py", "Python (cryptography): curve from the argument", "from cryptography.hazmat.primitives.asymmetric import ec\n\n\ndef make():\n    return ec.generate_private_key(ec.SECP384R1())\n", true, []string{"ECDSA-P384"}},
	{"src/hard/python/dsa.py", "Python (cryptography): DSA-1024 by keyword", "from cryptography.hazmat.primitives.asymmetric import dsa\n\nkey = dsa.generate_private_key(key_size=1024)\n", true, []string{"DSA-1024"}},
	{"src/hard/java/SizedKeys.java", "Java: generator variable, size from a constant", "import java.security.KeyPairGenerator;\n\nclass SizedKeys {\n    static final int KEY_BITS = 1024;\n\n    KeyPairGenerator gen() throws Exception {\n        KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\n        g.initialize(KEY_BITS);\n        return g;\n    }\n}\n", true, []string{"RSA-1024"}},
	{"src/hard/java/Curve.java", "Java: EC curve from ECGenParameterSpec", "import java.security.KeyPairGenerator;\nimport java.security.spec.ECGenParameterSpec;\n\nclass Curve {\n    KeyPairGenerator gen() throws Exception {\n        KeyPairGenerator g = KeyPairGenerator.getInstance(\"EC\");\n        g.initialize(new ECGenParameterSpec(\"secp521r1\"));\n        return g;\n    }\n}\n", true, []string{"ECDSA-P521"}},
	{"src/hard/java/Transform.java", "Java: cipher transformation in a constant", "import javax.crypto.Cipher;\n\nclass Transform {\n    private static final String MODE = \"AES/ECB/PKCS5Padding\";\n\n    Cipher c() throws Exception { return Cipher.getInstance(MODE); }\n}\n", false, []string{"AES-ECB"}},
	{"src/hard/js/destructured.js", "Node.js: destructured require, size in the options", "const { generateKeyPairSync } = require('node:crypto');\n\nmodule.exports = () => generateKeyPairSync('rsa', { modulusLength: 1024 });\n", true, []string{"RSA-1024"}},
	{"src/hard/ts/webcrypto.ts", "TypeScript (WebCrypto): RSA-OAEP 4096 algorithm object", "const alg = { name: 'RSA-OAEP', modulusLength: 4096, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' };\n\nexport const newKey = () => crypto.subtle.generateKey(alg, true, ['encrypt', 'decrypt']);\n", true, []string{"RSA-4096"}},
}

var sourceHarderNegatives = []struct{ path, note, code string }{
	{"src/hard/go/comments.go", "Go: crypto calls only in comments and strings", "package docs\n\n// Before: rsa.GenerateKey(rand.Reader, 2048) and md5.New().\nconst Example = \"des.NewTripleDESCipher(key)\"\n\nfunc Help() string { return Example }\n"},
	{"src/hard/go/vendor_rsa.go", "Go: a package named rsa that is not crypto/rsa", "package client\n\nimport \"example.com/billing/rsa\" // regional sales area\n\nfunc Totals() int { return rsa.GenerateKey(nil, 1) }\n"},
	{"src/hard/python/docstring.py", "Python: examples in a docstring and comments", "def migrate():\n    \"\"\"Replace rsa.generate_private_key(public_exponent=65537, key_size=2048)\n    and hashlib.md5(data) with post-quantum code.\"\"\"\n    # AES.new(key, AES.MODE_ECB) is forbidden here\n    return None\n"},
	{"src/hard/java/Javadoc.java", "Java: transformations in Javadoc and a text block", "/**\n * Never call Cipher.getInstance(\"DES\") or KeyPairGenerator.getInstance(\"RSA\").\n */\nclass Javadoc {\n    String doc = \"\"\"\n        MessageDigest.getInstance(\"MD5\")\n        \"\"\";\n}\n"},
	{"src/hard/js/template.js", "JavaScript: crypto calls in a template literal and a comment", "// crypto.createCipheriv('des-ede3-cbc', key, iv) was removed\nconst help = `Do not use createCipheriv('rc4', key) or createHash('md5')`;\nmodule.exports = { help };\n"},
}

func (g *gen) sourceCode() {
	for _, s := range sourceHarder {
		g.write(s.path, []byte(s.code), Sample{Category: "source code", Format: fCode, QuantumVulnerable: s.qv, Note: s.note, Algorithms: s.algs})
	}
	for _, s := range sourceHarderNegatives {
		g.neg("source code", s.path, s.note, []byte(s.code))
	}
	for _, s := range sourcePositives {
		g.pos("source code", s.path, fCode, true, s.note, []byte(s.code))
	}
	for _, s := range sourcePostQuantum {
		g.pos("source code", s.path, fCode, false, s.note, []byte(s.code))
	}
	for _, s := range sourceNegatives {
		g.neg("source code", s.path, s.note, []byte(s.code))
	}
}

func (g *gen) negatives() {
	rnd := make([]byte, 4096)
	rand.Read(rnd)
	g.neg("look-alikes", "negatives/random.bin", "4 KiB of random bytes", rnd)
	g.neg("look-alikes", "negatives/README.md", "documentation that talks about RSA keys and PEM headers",
		[]byte("# Key rotation\n\nOld services used RSA-2048 keys. A key file starts with `-----BEGIN RSA PRIVATE KEY-----`;\nnever commit one. Use ML-KEM-768 for new key exchange.\n"))
	g.neg("look-alikes", "negatives/truncated.pem", "a PEM header with no key body",
		[]byte("-----BEGIN RSA PRIVATE KEY-----\n-----END RSA PRIVATE KEY-----\n"))
	g.neg("look-alikes", "negatives/server.key", "a file named like a key that holds a placeholder",
		[]byte("# put the TLS key here at deploy time\n"))
	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	w, _ := zw.Create("report.csv")
	io.WriteString(w, "a,b\n1,2\n")
	g.check(zw.Close())
	g.neg("look-alikes", "negatives/plain.zip", "an unencrypted ZIP with no keys", zb.Bytes())
	var gb bytes.Buffer
	gz := gzip.NewWriter(&gb)
	io.WriteString(gz, strings.Repeat("log line\n", 100))
	gz.Close()
	g.neg("look-alikes", "negatives/app.log.gz", "a gzip file of logs", gb.Bytes())
	g.neg("look-alikes", "negatives/token.txt", "a base64url string with three dots that is not a JWE",
		[]byte(b64([]byte("not a header"))+"."+b64([]byte("x"))+"."+b64([]byte("y"))+"."+b64([]byte("z"))+"\n"))
	g.neg("look-alikes", "negatives/salted.txt", "text that mentions Salted__ mid-file",
		[]byte("The openssl enc format begins with Salted__ followed by the salt.\n"))
	g.neg("look-alikes", "negatives/data.json", "JSON with a field named private_key set to null",
		[]byte(`{"name":"svc","private_key":null,"public_key_url":"https://example.com/jwks.json"}`+"\n"))
	g.neg("look-alikes", "negatives/image.png", "a PNG image", pngBytes())
}

func pngBytes() []byte {
	// 1x1 transparent PNG.
	b, _ := base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==")
	return b
}

func (g *gen) tmp() string {
	d, err := os.MkdirTemp("", "scanbench")
	g.check(err)
	return d
}

func (g *gen) read(p string) []byte {
	b, err := os.ReadFile(p)
	g.check(err)
	return b
}

func (g *gen) openssl(args ...string) {
	if g.err != nil {
		return
	}
	out, err := exec.Command("openssl", args...).CombinedOutput()
	if err != nil {
		g.err = fmt.Errorf("openssl %s: %v: %s", args[0], err, out)
	}
}

func requireOpenSSL() error {
	out, err := exec.Command("openssl", "version").Output()
	if err != nil {
		return fmt.Errorf("the benchmark corpus needs the openssl command: %v", err)
	}
	if !strings.HasPrefix(string(out), "OpenSSL 3") {
		return fmt.Errorf("the benchmark corpus needs OpenSSL 3 (found %s)", strings.TrimSpace(string(out)))
	}
	return nil
}
