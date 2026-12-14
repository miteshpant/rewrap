package netscan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/pkg/scan"
)

func testTLSConfig(t *testing.T) *tls.Config {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "db.internal"}, DNSNames: []string{"db.internal"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}, MinVersion: tls.VersionTLS12}
}

// fakeDB serves a database protocol opening and then TLS (or refuses it).
func fakeDB(t *testing.T, proto string, offerTLS bool) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	cfg := testTLSConfig(t)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				switch proto {
				case "postgres":
					b := make([]byte, 8)
					if _, err := io.ReadFull(c, b); err != nil || binary.BigEndian.Uint32(b[4:]) != 80877103 {
						return
					}
					if !offerTLS {
						c.Write([]byte("N"))
						return
					}
					c.Write([]byte("S"))
				case "mysql":
					caps := uint16(0x0200 | 0x8000)
					if offerTLS {
						caps |= 0x0800
					}
					p := []byte{10}
					p = append(p, "8.4.3-fake"...)
					p = append(p, 0, 1, 0, 0, 0)
					p = append(p, "abcdefgh"...)
					p = append(p, 0)
					p = binary.LittleEndian.AppendUint16(p, caps)
					p = append(p, 0x21, 2, 0, 0, 0)
					pkt := []byte{byte(len(p)), byte(len(p) >> 8), 0, 0}
					c.Write(append(pkt, p...))
					if !offerTLS {
						return
					}
					req := make([]byte, 36)
					if _, err := io.ReadFull(c, req); err != nil || binary.LittleEndian.Uint32(req[4:])&0x0800 == 0 {
						return
					}
				}
				tc := tls.Server(c, cfg)
				tc.Handshake()
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestDatabaseTLS(t *testing.T) {
	for _, proto := range []string{"postgres", "mysql"} {
		addr := fakeDB(t, proto, true)
		f, err := Probe(context.Background(), mustTarget(t, "tls+"+proto+"://"+addr), scan.Options{SecrecyYears: 10})
		if err != nil {
			t.Fatalf("%s: %v", proto, err)
		}
		if f.Labels["protocol"] != proto || f.Labels["tls"] != "yes" || f.Labels["version"] != "TLS 1.3" || f.Labels["pq_key_exchange"] != "yes" ||
			!strings.HasPrefix(f.Location, "tls+"+proto+"://") || f.Labels["subject"] != "CN=db.internal" {
			t.Errorf("%s with TLS: %+v", proto, f.Labels)
		}
		if proto == "mysql" && f.Labels["server"] != "8.4.3-fake" {
			t.Errorf("mysql server version: %q", f.Labels["server"])
		}

		addr = fakeDB(t, proto, false)
		f, err = Probe(context.Background(), mustTarget(t, "tls+"+proto+"://"+addr), scan.Options{SecrecyYears: 10})
		if err != nil {
			t.Fatalf("%s without TLS: %v", proto, err)
		}
		if f.Labels["tls"] != "no" || f.Risk.String() != "high" || !strings.Contains(f.Algorithms[0].Advice, "in the clear") {
			t.Errorf("%s without TLS: %+v %v", proto, f.Labels, f.Risk)
		}
	}
	// Not a database: a plain TLS server answers the SSLRequest with TLS bytes.
	ln, _ := tls.Listen("tcp", "127.0.0.1:0", testTLSConfig(t))
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	if _, err := Probe(context.Background(), mustTarget(t, "tls+postgres://"+ln.Addr().String()), scan.Options{}); err == nil {
		t.Error("a non-database server was reported as a database")
	}
}

func mustTarget(t *testing.T, s string) Target {
	tg, err := ParseTarget(s)
	if err != nil {
		t.Fatal(err)
	}
	return tg
}

func TestDatabaseTarget(t *testing.T) {
	for in, want := range map[string]string{
		"postgres://scanner@db.internal:6543/app?sslmode=require": "tls+postgres://db.internal:6543",
		"postgresql://u@pg/app":                                   "tls+postgres://pg:5432",
		"mysql://root:pw@db2/app":                                 "tls+mysql://db2:3306",
	} {
		tg, ok := DatabaseTarget(in)
		if !ok || tg.String() != want {
			t.Errorf("%s: %v %v", in, tg, ok)
		}
	}
	for _, in := range []string{"sqlite:///tmp/x.db", "postgres:///app?host=/var/run/postgresql", "s3://b"} {
		if _, ok := DatabaseTarget(in); ok {
			t.Errorf("%s: should have no TLS target", in)
		}
	}
	res := scan.NewResult("x", scan.Options{})
	AddDatabaseTLS(context.Background(), res, "postgres://u@"+fakeDB(t, "postgres", false)+"/app", scan.Options{})
	if len(res.Findings) != 1 || res.Findings[0].Labels["tls"] != "no" {
		t.Fatalf("%+v", res.Findings)
	}
}

// Real servers, when the CI job provides them: REWRAP_TEST_DB_TLS lists
// target=yes|no pairs, comma separated.
func TestRealDatabaseTLS(t *testing.T) {
	spec := os.Getenv("REWRAP_TEST_DB_TLS")
	if spec == "" {
		t.Skip("REWRAP_TEST_DB_TLS not set")
	}
	for _, kv := range strings.Split(spec, ",") {
		target, want, _ := strings.Cut(kv, "=")
		f, err := Probe(context.Background(), mustTarget(t, target), scan.Options{SecrecyYears: 10})
		if err != nil {
			t.Errorf("%s: %v", target, err)
			continue
		}
		if f.Labels["tls"] != want {
			t.Errorf("%s: tls %q, want %q (%+v)", target, f.Labels["tls"], want, f.Labels)
			continue
		}
		t.Logf("%s: tls=%s version=%s key exchange=%s pq=%s server=%s", target, f.Labels["tls"], f.Labels["version"], f.Labels["key_exchange"], f.Labels["pq_key_exchange"], f.Labels["server"])
	}
}
