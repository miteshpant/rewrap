// SPDX-License-Identifier: FSL-1.1-ALv2

package scanbench

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/winstore"
)

// The Windows category: certificate store entries (as read from the
// stores) and AD CS templates (as exported with ldifde), with look-alikes
// that must not be reported. Each Sample's Path is the location the
// scanner should (or must not) report.

// WindowsSamples returns store entries, an LDIF export, and their labels.
func WindowsSamples() ([]winstore.Entry, string, []Sample, error) {
	const host, cat = "BENCH01", "Windows"
	var samples []Sample
	var entries []winstore.Entry
	pos := func(loc, format string, qv bool, note string) {
		samples = append(samples, Sample{Path: loc, Category: cat, Format: format, QuantumVulnerable: qv, Note: note})
	}
	neg := func(loc, note string) {
		samples = append(samples, Sample{Path: loc, Category: cat, Negative: true, Note: note})
	}
	storeLoc := func(store string, der []byte) string {
		sum := sha1.Sum(der)
		return "winstore://" + host + "/" + strings.ReplaceAll(store, `\`, "/") + "/" + strings.ToUpper(hex.EncodeToString(sum[:]))
	}
	mk := func(key, pub any, sig x509.SignatureAlgorithm, cn string) ([]byte, error) {
		t := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour), SignatureAlgorithm: sig}
		return x509.CreateCertificate(rand.Reader, t, t, pub, key)
	}
	r2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, "", nil, err
	}
	r1024, _ := rsa.GenerateKey(rand.Reader, 1024) //rewrap:ignore go-weak-rsa-size a weak key the benchmark must detect
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	add := func(store string, der []byte, hasKey bool, provider, exportable, note string, positive bool) {
		entries = append(entries, winstore.Entry{Store: store, DER: der, HasKey: hasKey, Provider: provider, Exportable: exportable})
		if positive {
			pos(storeLoc(store, der), winstore.FormatStoreCert, true, note)
		} else {
			neg(storeLoc(store, der), note)
		}
	}
	for _, c := range []struct {
		store, provider, exportable, cn, note string
		key, pub                              any
		sig                                   x509.SignatureAlgorithm
	}{
		{`LocalMachine\My`, "Microsoft Software Key Storage Provider", "yes", "web01", "RSA-2048 server certificate, exportable key", r2048, &r2048.PublicKey, x509.SHA256WithRSA},
		{`LocalMachine\My`, "Microsoft Platform Crypto Provider", "no", "web01-tpm", "ECDSA P-256, key in the TPM", ec, &ec.PublicKey, x509.ECDSAWithSHA256},
		{`CurrentUser\My`, "Microsoft Enhanced RSA and AES Cryptographic Provider", "", "alice", "RSA-1024 with SHA-1, legacy CryptoAPI key", r1024, &r1024.PublicKey, x509.SHA1WithRSA},
		{`LocalMachine\Remote Desktop`, "Microsoft Software Key Storage Provider", "no", "rdp", "Remote Desktop certificate", r2048, &r2048.PublicKey, x509.SHA256WithRSA},
		{`LocalMachine\Root`, "", "", "Example Root", "trusted root, no private key", r2048, &r2048.PublicKey, x509.SHA256WithRSA},
	} {
		der, err := mk(c.key, c.pub, c.sig, c.cn)
		if err != nil {
			return nil, "", nil, err
		}
		add(c.store, der, c.provider != "", c.provider, c.exportable, c.note, true)
	}
	// Look-alikes: store blobs that are not certificates.
	for i, junk := range [][]byte{[]byte("-----BEGIN NOT A CERTIFICATE-----"), {0x30, 0x03, 0x02, 0x01, 0x00}} {
		add(`LocalMachine\My`, junk, false, "", "", fmt.Sprintf("store blob %d that is not a certificate", i), false)
	}

	// AD CS templates.
	base := "CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=bench,DC=example"
	period := func(days int64) string {
		b := make([]byte, 8)
		binary.LittleEndian.PutUint64(b, uint64(-days*864000000000))
		return base64.StdEncoding.EncodeToString(b)
	}
	var ldif strings.Builder
	tmpl := func(cn string, schema, minKey int, days int64, extra string, note string, qv bool) {
		fmt.Fprintf(&ldif, "dn: CN=%s,%s\nobjectClass: top\nobjectClass: pKICertificateTemplate\ncn: %s\nmsPKI-Template-Schema-Version: %d\nmsPKI-Minimal-Key-Size: %d\npKIExpirationPeriod:: %s\nmsPKI-Cert-Template-OID: 1.3.6.1.4.1.311.21.8.%d\n%s\n",
			cn, base, cn, schema, minKey, period(days), len(cn), extra)
		pos("adcs://bench.example/template/"+cn, winstore.FormatTemplate, qv, note)
	}
	tmpl("WebServer", 1, 2048, 730, "pKIExtendedKeyUsage: 1.3.6.1.5.5.7.3.1\n", "v1 RSA-2048 web server template", true)
	tmpl("User", 1, 2048, 365, "pKIExtendedKeyUsage: 1.3.6.1.5.5.7.3.2\npKIDefaultCSPs: 1,Microsoft Base Cryptographic Provider v1.0\n", "v1 user template, base CSP", true)
	tmpl("LegacyRSA1024", 2, 1024, 1825, "", "RSA-1024 for five years", true)
	tmpl("ECCServers", 4, 384, 365, "msPKI-RA-Application-Policies: msPKI-Asymmetric-Algorithm`PZPWSTR`ECDSA_P384`msPKI-Hash-Algorithm`PZPWSTR`SHA384`\n", "v4 ECDSA P-384", true)
	tmpl("AnySubjectVPN", 2, 2048, 365, "msPKI-Certificate-Name-Flag: 1\npKIExtendedKeyUsage: 1.3.6.1.5.5.7.3.2\n", "enrollee supplies subject for client auth (ESC1)", true)
	// Look-alikes: other objects an export of the configuration partition holds.
	fmt.Fprintf(&ldif, "dn: CN=Bench-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,DC=bench,DC=example\nobjectClass: top\nobjectClass: pKIEnrollmentService\ncn: Bench-CA\n\n")
	neg("adcs://bench.example/template/Bench-CA", "an enrollment service, not a template")
	fmt.Fprintf(&ldif, "dn: CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=bench,DC=example\nobjectClass: top\nobjectClass: msPKI-Enterprise-Oid\ncn: OID\n\n")
	neg("adcs://bench.example/template/OID", "the OID container, not a template")
	return entries, ldif.String(), samples, nil
}
