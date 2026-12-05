package netscan

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"sync"
	"time"
)

// Compat verdicts.
const (
	CompatOK          = "ok"
	CompatBroken      = "broken"
	CompatUnreachable = "unreachable"
)

// Attempt is one handshake of a compatibility check.
type Attempt struct {
	OK               bool   `json:"ok"`
	Error            string `json:"error,omitempty"`
	Group            string `json:"group,omitempty"`
	ClientHelloBytes int    `json:"client_hello_bytes"`
	Millis           int64  `json:"millis"`
}

// CompatResult says whether a network path tolerates the larger ClientHello
// of a post-quantum key exchange.
type CompatResult struct {
	Target    string  `json:"target"`
	Verdict   string  `json:"verdict"`
	Summary   string  `json:"summary"`
	Classical Attempt `json:"classical"`
	Large     Attempt `json:"post_quantum"`
}

// countingConn counts the bytes the client sends before the server answers:
// the client's first flight, which for TLS is the ClientHello.
type countingConn struct {
	net.Conn
	mu       sync.Mutex
	sent     int
	answered bool
}

func (c *countingConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.mu.Lock()
	if !c.answered {
		c.sent += n
	}
	c.mu.Unlock()
	return n, err
}

func (c *countingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.mu.Lock()
		c.answered = true
		c.mu.Unlock()
	}
	return n, err
}

func attempt(ctx context.Context, t Target, groups []tls.CurveID, minVersion uint16) Attempt {
	start := time.Now()
	d := net.Dialer{Timeout: Timeout}
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	raw, err := d.DialContext(ctx, "tcp", net.JoinHostPort(t.Host, t.Port))
	if err != nil {
		return Attempt{Error: shortErr(err)}
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(Timeout))
	cc := &countingConn{Conn: raw}
	cfg := baseConfig(t)
	cfg.CurvePreferences, cfg.MinVersion = groups, minVersion
	c := tls.Client(cc, cfg)
	err = c.HandshakeContext(ctx)
	a := Attempt{ClientHelloBytes: cc.sent, Millis: time.Since(start).Milliseconds()}
	if err != nil {
		a.Error = shortErr(err)
		return a
	}
	a.OK = true
	a.Group = groupName(c.ConnectionState().CurveID)
	return a
}

// Compat checks whether the path to a TLS endpoint tolerates a post-quantum
// ClientHello. It makes a small classical handshake (X25519, or P-256 in FIPS mode), then a
// large one offering X25519MLKEM768 (about 1.2 kB more key share, so the
// ClientHello usually spans two TCP segments). The large handshake tests the
// path even when the server itself has no post-quantum support: such a
// server simply picks X25519.
func Compat(ctx context.Context, t Target) CompatResult {
	r := CompatResult{Target: t.String()}
	// P-256 is offered too so the check works in FIPS 140-3 mode, where Go
	// does not allow X25519; only the first group gets a key share.
	r.Classical = attempt(ctx, t, []tls.CurveID{tls.X25519, tls.CurveP256}, tls.VersionTLS12)
	if !r.Classical.OK {
		r.Verdict = CompatUnreachable
		r.Summary = "no classical TLS handshake either (" + r.Classical.Error + "); the path cannot be judged"
		return r
	}
	large := []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.X25519, tls.CurveP256}
	r.Large = attempt(ctx, t, large, tls.VersionTLS13)
	if !r.Large.OK { // one retry, to rule out a transient failure
		r.Large = attempt(ctx, t, large, tls.VersionTLS13)
	}
	switch {
	case !r.Large.OK:
		r.Verdict = CompatBroken
		r.Summary = fmt.Sprintf("a %d-byte post-quantum ClientHello fails (%s) while a %d-byte classical one succeeds: "+
			"a firewall, proxy or load balancer on this path (or the server) mishandles ClientHellos split across TCP segments. "+
			"Fix or bypass it before turning on post-quantum key exchange for clients on this path.",
			r.Large.ClientHelloBytes, r.Large.Error, r.Classical.ClientHelloBytes)
	case isPQName(r.Large.Group):
		r.Verdict = CompatOK
		r.Summary = fmt.Sprintf("the path carries a %d-byte post-quantum ClientHello and the server negotiated %s (handshake %d ms vs %d ms classical)",
			r.Large.ClientHelloBytes, r.Large.Group, r.Large.Millis, r.Classical.Millis)
	default:
		r.Verdict = CompatOK
		r.Summary = fmt.Sprintf("the path carries a %d-byte post-quantum ClientHello, but the server does not offer post-quantum key exchange (it chose %s): enabling it on the server is safe for this path",
			r.Large.ClientHelloBytes, r.Large.Group)
	}
	return r
}

func isPQName(g string) bool {
	for _, c := range pqGroups {
		if groupName(c) == g {
			return true
		}
	}
	return false
}
