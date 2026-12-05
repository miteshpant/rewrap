package netscan

import (
	"context"
	"crypto/tls"
	"net"
	"strings"
	"testing"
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
