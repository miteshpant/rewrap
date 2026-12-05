package netscan

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/miteshpant/rewrap/pkg/scan"
)

// fakeSSL3 serves a server that answers only SSL 3.0 ClientHellos with a
// ServerHello, and every other hello with a handshake_failure alert.
func fakeSSL3(t *testing.T, accept3 bool) Target {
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
				hdr := make([]byte, 5)
				if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 0x16 {
					return
				}
				body := make([]byte, int(hdr[3])<<8|int(hdr[4]))
				if _, err := io.ReadFull(c, body); err != nil || len(body) < 6 || body[0] != 1 {
					return
				}
				if accept3 && body[4] == 3 && body[5] == 0 {
					hello := []byte{2, 0, 0, 38, 3, 0}
					hello = append(hello, make([]byte, 32)...) // random
					hello = append(hello, 0, 0x00, 0x0a, 0)    // no session id, TLS_RSA_WITH_3DES_EDE_CBC_SHA, null compression
					c.Write(append([]byte{0x16, 3, 0, 0, byte(len(hello))}, hello...))
					return
				}
				c.Write([]byte{0x15, 3, 0, 0, 2, 2, 40}) // fatal handshake_failure
			}(c)
		}
	}()
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	return Target{Scheme: "tls", Host: host, Port: port}
}

func TestSSL3Probe(t *testing.T) {
	if !supportsSSL3(context.Background(), fakeSSL3(t, true)) {
		t.Fatal("SSL 3.0 server not detected")
	}
	if supportsSSL3(context.Background(), fakeSSL3(t, false)) {
		t.Fatal("server that refuses SSL 3.0 reported as accepting it")
	}
}

// A server that speaks only SSL 3.0 is reported, not treated as unreachable.
func TestSSL3OnlyServerIsReported(t *testing.T) {
	tg := fakeSSL3(t, true)
	f, err := Probe(context.Background(), tg, scan.Options{})
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if f.Labels["version"] != "SSL 3.0" || f.Labels["legacy_versions"] != "yes" || !strings.Contains(f.Detail, "SSL 3.0") {
		t.Fatalf("finding: %+v", f)
	}
	found := false
	for _, a := range f.Algorithms {
		found = found || a.Name == "SSL 3.0"
	}
	if !found {
		t.Fatalf("SSL 3.0 not among algorithms: %+v", f.Algorithms)
	}
}
