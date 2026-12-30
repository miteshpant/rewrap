// Package demo generates a realistic sample environment: a data directory
// full of legacy, quantum-vulnerable cryptography plus the keys needed to
// migrate it. It powers `rewrap demo`, the docs and the hosted demo.
package demo

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"golang.org/x/crypto/ssh"

	"github.com/miteshpant/rewrap"
	"github.com/miteshpant/rewrap/pkg/kem"
	"github.com/miteshpant/rewrap/pkg/keyring"
	"github.com/miteshpant/rewrap/pkg/policy"
)

// Layout describes what Generate created.
type Layout struct {
	Data string // directory to scan and migrate
	// Services holds server settings and dependency files, the kind of
	// finding rewrap fix changes (next to Data, so Data's numbers stay).
	Services string
	Keyring  string // Rewrap keyring with legacy and PQ keys
	PGPKey   string // armored OpenPGP private key for the .gpg archives
	// Logs holds three days of sample network sensor logs (zeek/ssl.log)
	// for rewrap traffic; see TrafficLog.
	Logs  string
	Files []string
}

// Generate writes the demo environment under dir.
func Generate(dir string) (*Layout, error) {
	l := &Layout{
		Data:     filepath.Join(dir, "data"),
		Services: filepath.Join(dir, "services"),
		Keyring:  filepath.Join(dir, "keys", "keyring.json"),
		PGPKey:   filepath.Join(dir, "keys", "pgp-private.asc"),
		Logs:     filepath.Join(dir, "logs"),
	}
	if err := os.MkdirAll(filepath.Join(dir, "keys"), 0o700); err != nil {
		return nil, err
	}
	write := func(rel string, b []byte) error {
		p := filepath.Join(l.Data, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		l.Files = append(l.Files, rel)
		return os.WriteFile(p, b, 0o644)
	}

	// Rewrap keyring: a legacy classical key (what old backups used) and a
	// post-quantum hybrid key (what they will be upgraded to).
	kr, err := keyring.Open(l.Keyring)
	if err != nil {
		return nil, err
	}
	if _, err := kr.Generate(kem.NameX25519, "legacy backup key (2019)"); err != nil {
		return nil, err
	}
	if _, err := kr.Generate(kem.NameHybrid, "post-quantum backup key"); err != nil {
		return nil, err
	}
	if err := kr.Save(); err != nil {
		return nil, err
	}
	c := rewrap.New(kr, policy.Builtin())
	for _, name := range []string{"2019-q4", "2020-q1", "2021-q2"} {
		ct, err := c.Encrypt([]byte(strings.Repeat("customer-ledger "+name+"\n", 2000)), "legacy-x25519")
		if err != nil {
			return nil, err
		}
		if err := write("backups/ledger-"+name+".db.rwp", ct); err != nil {
			return nil, err
		}
	}
	ct, err := c.Encrypt([]byte("customer-ledger 2025-q3\n"), "pq-hybrid")
	if err != nil {
		return nil, err
	}
	if err := write("backups/ledger-2025-q3.db.rwp", ct); err != nil {
		return nil, err
	}

	// OpenPGP archives encrypted to an RSA-3072 key.
	ent, err := openpgp.NewEntity("Finance Archive", "demo", "archive@example.com",
		&packet.Config{Algorithm: packet.PubKeyAlgoRSA, RSABits: 3072})
	if err != nil {
		return nil, err
	}
	var keyBuf bytes.Buffer
	aw, _ := armor.Encode(&keyBuf, openpgp.PrivateKeyType, nil)
	if err := ent.SerializePrivate(aw, nil); err != nil {
		return nil, err
	}
	aw.Close()
	if err := os.WriteFile(l.PGPKey, keyBuf.Bytes(), 0o600); err != nil {
		return nil, err
	}
	for _, name := range []string{"finance-2018.tar", "hr-records-2017.tar"} {
		var buf bytes.Buffer
		w, err := openpgp.Encrypt(&buf, []*openpgp.Entity{ent}, nil, nil, nil)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(w, "archived records: %s\n", name)
		w.Close()
		if err := write("archive/"+name+".gpg", buf.Bytes()); err != nil {
			return nil, err
		}
	}

	// Certificates and keys.
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err := write("certs/api.example.com.crt", certPEM(ec, &ec.PublicKey, "api.example.com", time.Now().AddDate(1, 0, 0))); err != nil {
		return nil, err
	}
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		return nil, err
	}
	if err := write("certs/legacy-vpn.crt", certPEM(small, &small.PublicKey, "vpn.example.com", time.Now().AddDate(0, -2, 0))); err != nil {
		return nil, err
	}
	svc, _ := rsa.GenerateKey(rand.Reader, 2048)
	if err := write("keys/service-account.pem", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(svc)})); err != nil {
		return nil, err
	}
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	blk, err := ssh.MarshalPrivateKey(edPriv, "deploy@ci")
	if err != nil {
		return nil, err
	}
	if err := write("keys/deploy_ed25519", pem.EncodeToMemory(blk)); err != nil {
		return nil, err
	}

	// Tokens, archives and password-encrypted exports.
	jwe := func(h string) []byte {
		return []byte(base64.RawURLEncoding.EncodeToString([]byte(h)) + ".ZW5jcnlwdGVka2V5.aXY.Y2lwaGVydGV4dA.dGFn")
	}
	if err := write("tokens/session.jwe", jwe(`{"alg":"RSA-OAEP-256","enc":"A256GCM"}`)); err != nil {
		return nil, err
	}
	if err := write("tokens/partner-legacy.jwe", jwe(`{"alg":"RSA1_5","enc":"A128CBC-HS256"}`)); err != nil {
		return nil, err
	}
	zip := make([]byte, 30)
	copy(zip, "PK\x03\x04")
	binary.LittleEndian.PutUint16(zip[6:], 1) // encrypted, ZipCrypto
	binary.LittleEndian.PutUint16(zip[8:], 8)
	if err := write("exports/customers-2016.zip", append(zip, "customers.csv"...)); err != nil {
		return nil, err
	}
	salted := append([]byte("Salted__"), make([]byte, 40)...)
	rand.Read(salted[8:])
	if err := write("exports/payroll.csv.enc", salted); err != nil {
		return nil, err
	}
	if err := write("docs/README.txt", []byte("This folder is demo data generated by `rewrap demo`.\n")); err != nil {
		return nil, err
	}
	if err := writeServices(l.Services); err != nil {
		return nil, err
	}
	// Sample traffic logs, dated the last three days so the coverage
	// report reads as current.
	if err := os.MkdirAll(filepath.Join(l.Logs, "zeek"), 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(l.Logs, "zeek", "ssl.log"), TrafficLog(time.Now().AddDate(0, 0, -3)), 0o644); err != nil {
		return nil, err
	}
	return l, nil
}

func certPEM(key any, pub any, cn string, notAfter time.Time) []byte {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: notAfter.AddDate(-2, 0, 0), NotAfter: notAfter, DNSNames: []string{cn},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		panic(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// demoServices are four small services whose findings rewrap fix's rules
// change: a TLS setting, an SSH setting, and three dependency files.
var demoServices = map[string]string{
	"web/nginx.conf": `server {
    listen 443 ssl;
    server_name shop.example.com;
    ssl_certificate /etc/ssl/shop.crt;
    ssl_certificate_key /etc/ssl/shop.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519:prime256v1;
}
`,
	"bastion/sshd_config": "Port 22\nPermitRootLogin no\nKexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n",
	"billing/go.mod":      "module example.com/billing\n\ngo 1.19\n",
	"billing/main.go": `package main

import (
	"crypto/tls"
	"log"
	"net/http"
)

func main() {
	srv := &http.Server{Addr: ":8443", TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	log.Fatal(srv.ListenAndServeTLS("billing.crt", "billing.key"))
}
`,
	"reports/requirements.txt": "requests==2.32.3\ncryptography==46.0.3\n",
	"portal/package.json": `{
  "name": "portal",
  "version": "1.0.0",
  "engines": {
    "node": ">=18"
  }
}
`,
}

func writeServices(dir string) error {
	for rel, body := range demoServices {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			return err
		}
	}
	return nil
}
