package netscan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

// brokenMiddlebox forwards to backend but drops any connection whose
// first client flight is larger than limit bytes, like old firewalls and
// proxies that cannot handle a ClientHello split across TCP segments.
func brokenMiddlebox(t *testing.T, backend string, limit int) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				b, err := net.Dial("tcp", backend)
				if err != nil {
					return
				}
				defer b.Close()
				serverSpoke := make(chan struct{})
				go func() {
					buf := make([]byte, 32<<10)
					first := true
					for {
						n, err := b.Read(buf)
						if n > 0 && first {
							close(serverSpoke)
							first = false
						}
						if n > 0 {
							c.Write(buf[:n])
						}
						if err != nil {
							c.Close()
							return
						}
					}
				}()
				buf := make([]byte, 32<<10)
				seen := 0
				for {
					n, err := c.Read(buf)
					select {
					case <-serverSpoke:
					default:
						seen += n
						if seen > limit {
							return // drop the connection
						}
					}
					if n > 0 {
						b.Write(buf[:n])
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

func target(t *testing.T, s string) Target {
	tg, err := ParseTarget(s)
	if err != nil {
		t.Fatal(err)
	}
	return tg
}

func TestCompatPostQuantumServer(t *testing.T) {
	srv := tlsServer(t, nil)
	r := Compat(context.Background(), target(t, srv))
	if r.Verdict != CompatOK || !r.Large.OK || r.Large.Group != "X25519MLKEM768" || r.Large.ClientHelloBytes < 1200 || r.Classical.ClientHelloBytes >= r.Large.ClientHelloBytes {
		t.Fatalf("%+v", r)
	}
}

func TestCompatClassicalServerStillTestsThePath(t *testing.T) {
	srv := tlsServer(t, func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} })
	r := Compat(context.Background(), target(t, srv))
	if r.Verdict != CompatOK || r.Large.Group != "X25519" || !strings.Contains(r.Summary, "server does not offer") {
		t.Fatalf("%+v", r)
	}
}

func TestCompatDetectsBrokenPath(t *testing.T) {
	srv := tlsServer(t, nil)
	mb := brokenMiddlebox(t, strings.TrimPrefix(srv, "tls://"), 1000)
	r := Compat(context.Background(), target(t, "tls://"+mb))
	if r.Verdict != CompatBroken || !r.Classical.OK || r.Large.OK || !strings.Contains(r.Summary, "split across") {
		t.Fatalf("%+v", r)
	}
}

func TestCompatUnreachable(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	if r := Compat(context.Background(), target(t, "tls://"+addr)); r.Verdict != CompatUnreachable {
		t.Fatalf("%+v", r)
	}
}

// QA SCAN-16: servers that accept only P-384, only post-quantum key
// exchange, or only TLS 1.2 RSA key transport are reachable, not
// "unreachable".
func TestCompatUnusualServersAreReachable(t *testing.T) {
	for name, mutate := range map[string]func(*tls.Config){
		"P-384 only": func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.CurveP384} },
		"PQ only": func(c *tls.Config) {
			c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
			c.MinVersion = tls.VersionTLS13
		},
		"TLS 1.2 RSA key transport only": func(c *tls.Config) {
			c.MaxVersion = tls.VersionTLS12
			c.CipherSuites = []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}
		},
	} {
		r := Compat(context.Background(), target(t, tlsServer(t, mutate)))
		if r.Verdict != CompatOK {
			t.Errorf("%s: %s: %s", name, r.Verdict, r.Summary)
		}
	}
}

// QA SCAN-16: a server that supports post-quantum key exchange but picks
// X25519 whenever the client offers it is reported as supporting it, not
// as "does not offer post-quantum key exchange".
func TestCompatServerPreferringClassical(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"}, NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	srv := tlsServer(t, func(c *tls.Config) {
		c.Certificates = []tls.Certificate{cert}
		c.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			if slices.Contains(h.SupportedCurves, tls.X25519) {
				return &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: []tls.CurveID{tls.X25519}}, nil
			}
			return nil, nil
		}
	})
	r := Compat(context.Background(), target(t, srv))
	if r.Verdict != CompatOK || r.PQOnly == nil || !r.PQOnly.OK || !strings.Contains(r.Summary, "supports X25519MLKEM768 but prefers X25519") {
		t.Errorf("%s: %s (classical: %+v)", r.Verdict, r.Summary, r.Classical)
	}
}

// REM-13: a TLS 1.2-only server was told that enabling post-quantum key
// exchange is safe; it needs TLS 1.3 first.
func TestCompatTLS12ServerNeedsTLS13First(t *testing.T) {
	srv := tlsServer(t, func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 })
	r := Compat(context.Background(), target(t, srv))
	if r.Verdict != CompatOK || r.Large.Version != "TLS 1.2" || !strings.Contains(r.Summary, "needs TLS 1.3") || strings.Contains(r.Summary, "is safe") {
		t.Fatalf("%+v", r)
	}
}
