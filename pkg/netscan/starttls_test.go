package netscan

import (
	"bufio"
	"crypto/tls"
	"net"
	"strings"
	"testing"
	"time"
)

// fakeStartTLS serves a STARTTLS opening, then TLS (or plaintext only).
func fakeStartTLS(t *testing.T, proto string, offer bool) string {
	cfg := testTLSConfig(t)
	cfg.CurvePreferences = []tls.CurveID{tls.X25519}
	addr := rawServer(t, func(_ int, c net.Conn) {
		c.SetDeadline(time.Now().Add(5 * time.Second))
		br := bufio.NewReader(c)
		upgrade := func() {
			s := tls.Server(c, cfg)
			s.Handshake()
			time.Sleep(50 * time.Millisecond)
		}
		switch proto {
		case "smtp":
			c.Write([]byte("220 mx.example.test ESMTP \x1b[31mPostfix\r\n"))
			br.ReadString('\n') // EHLO
			if offer {
				c.Write([]byte("250-mx.example.test\r\n250-PIPELINING\r\n250-STARTTLS\r\n250 8BITMIME\r\n"))
				br.ReadString('\n')
				c.Write([]byte("220 2.0.0 Ready to start TLS\r\n"))
				upgrade()
			} else {
				c.Write([]byte("250-mx.example.test\r\n250 8BITMIME\r\n"))
			}
		case "imap":
			c.Write([]byte("* OK [CAPABILITY IMAP4rev1 STARTTLS] ready\r\n"))
			br.ReadString('\n')
			if offer {
				c.Write([]byte("a1 OK Begin TLS negotiation now\r\n"))
				upgrade()
			} else {
				c.Write([]byte("a1 BAD unknown command\r\n"))
			}
		case "pop3":
			c.Write([]byte("+OK POP3 ready\r\n"))
			br.ReadString('\n')
			if offer {
				c.Write([]byte("+OK Begin TLS\r\n"))
				upgrade()
			} else {
				c.Write([]byte("-ERR unknown\r\n"))
			}
		case "ldap":
			req := make([]byte, len(ldapStartTLSRequest))
			if _, err := br.Read(req); err != nil {
				return
			}
			code := byte(0)
			if !offer {
				code = 2
			}
			// LDAPMessage{id 1, ExtendedResponse{resultCode, matchedDN "", diagnostic ""}}
			c.Write([]byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, code, 0x04, 0x00, 0x04, 0x00})
			if offer {
				upgrade()
			}
		}
	})
	return "tls+" + proto + "://" + addr
}

func TestStartTLSProtocols(t *testing.T) {
	for _, proto := range []string{"smtp", "imap", "pop3", "ldap"} {
		f := probe(t, fakeStartTLS(t, proto, true))
		if f.Labels["tls"] != "yes" || f.Labels["protocol"] != proto || f.Labels["key_exchange"] != "X25519" || f.Labels["pq_key_exchange"] != "no" {
			t.Errorf("%s with STARTTLS: %+v", proto, f.Labels)
		}
		f = probe(t, fakeStartTLS(t, proto, false))
		if f.Labels["tls"] != "no" || !strings.Contains(f.Detail, "STARTTLS not offered") {
			t.Errorf("%s without STARTTLS: %+v %s", proto, f.Labels, f.Detail)
		}
	}
	f := probe(t, fakeStartTLS(t, "smtp", true))
	if s := f.Labels["server"]; !strings.Contains(s, "mx.example.test") || strings.Contains(s, "\x1b") {
		t.Errorf("SMTP greeting: %q", s)
	}
}

// A mail server that never stops talking before TLS is cut off.
func TestStartTLSFloodIsBounded(t *testing.T) {
	addr := rawServer(t, func(_ int, c net.Conn) {
		line := []byte("220-" + strings.Repeat("x", 1000) + "\r\n")
		for {
			if _, err := c.Write(line); err != nil {
				return
			}
		}
	})
	tg, _ := ParseTarget("tls+smtp://" + addr)
	start := time.Now()
	if _, err := Probe(t.Context(), tg, scanOpts()); err == nil {
		t.Fatal("flood accepted")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("took %v", time.Since(start))
	}
}
