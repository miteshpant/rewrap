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
	Version          string `json:"version,omitempty"` // negotiated TLS version, e.g. "TLS 1.3"
	ClientHelloBytes int    `json:"client_hello_bytes"`
	Millis           int64  `json:"millis"`
	// inconclusive: the attempt failed without an answer from the server
	// (it could not connect, or timed out).
	inconclusive bool
}

// CompatResult says whether a network path tolerates the larger ClientHello
// of a post-quantum key exchange.
type CompatResult struct {
	Target    string  `json:"target"`
	Verdict   string  `json:"verdict"`
	Summary   string  `json:"summary"`
	Classical Attempt `json:"classical"`
	Large     Attempt `json:"post_quantum"`
	// PQOnly is a handshake offering only post-quantum groups, made when
	// the others leave open whether the server supports them.
	PQOnly *Attempt `json:"post_quantum_only,omitempty"`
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

// classicalGroups are every classical group a server may require (a
// CNSA-style server accepts only P-384); allSuites adds the RSA key
// transport suites Go leaves out by default, so a TLS 1.2 RSA-only server
// is reachable too (QA SCAN-16).
var (
	classicalGroups = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
	allSuites       = func() []uint16 {
		var ids []uint16
		for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
			ids = append(ids, s.ID)
		}
		return ids
	}()
)

func attempt(ctx context.Context, t Target, groups []tls.CurveID, minVersion uint16) Attempt {
	return attemptSuites(ctx, t, groups, minVersion, allSuites)
}

func attemptSuites(ctx context.Context, t Target, groups []tls.CurveID, minVersion uint16, suites []uint16) Attempt {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	raw, err := dial(ctx, t)
	if err != nil {
		return Attempt{Error: shortErr(err), inconclusive: true}
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(Timeout))
	cc := &countingConn{Conn: raw}
	cfg := baseConfig(t)
	cfg.CurvePreferences, cfg.MinVersion, cfg.CipherSuites = groups, minVersion, suites
	c := tls.Client(cc, cfg)
	err = c.HandshakeContext(ctx)
	a := Attempt{ClientHelloBytes: cc.sent, Millis: time.Since(start).Milliseconds()}
	if err != nil {
		a.Error = shortErr(err)
		a.inconclusive = inconclusive(err)
		return a
	}
	a.OK = true
	a.Group = groupName(c.ConnectionState().CurveID)
	a.Version = tls.VersionName(c.ConnectionState().Version)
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
	// Every handshake of the check goes to one address.
	pt, err := pin(ctx, t)
	if err != nil {
		r.Verdict = CompatUnreachable
		r.Summary = "no connection could be made (" + shortErr(err) + "); the path cannot be judged"
		return r
	}
	t = pt
	// Only the first group gets a key share; the others let a server that
	// requires P-256 or P-384 (or FIPS mode, where Go has no X25519) ask
	// for it.
	r.Classical = attempt(ctx, t, classicalGroups, tls.VersionTLS12)
	if !r.Classical.OK {
		// A server that accepts only post-quantum key exchange is
		// reachable, and the path evidently carries its ClientHello.
		pq := attempt(ctx, t, pqGroups, tls.VersionTLS13)
		if pq.OK {
			r.Large, r.Verdict = pq, CompatOK
			r.Summary = fmt.Sprintf("the server accepts only post-quantum key exchange (it chose %s), and the path carries the %d-byte ClientHello",
				pq.Group, pq.ClientHelloBytes)
			return r
		}
		r.Verdict = CompatUnreachable
		r.Summary = "no TLS handshake succeeded, classical or post-quantum (" + r.Classical.Error + "); the path cannot be judged"
		return r
	}
	// TLS 1.2 stays allowed: a TLS 1.2 server ignores the post-quantum key
	// share, so the path is still tested with the large ClientHello.
	large := append(append([]tls.CurveID{}, pqGroups...), classicalGroups...)
	r.Large = attempt(ctx, t, large, tls.VersionTLS12)
	if !r.Large.OK { // one retry, to rule out a transient failure
		r.Large = attempt(ctx, t, large, tls.VersionTLS12)
	}
	if !r.Large.OK {
		// Before blaming the path, check that the server still answers a
		// small handshake now: a server that went away (or answers only
		// once) is not a path that breaks large ClientHellos.
		if again := attempt(ctx, t, classicalGroups, tls.VersionTLS12); !again.OK {
			r.Verdict = CompatUnreachable
			r.Summary = fmt.Sprintf("the server stopped answering during the check (a classical handshake that worked at first now fails: %s), so the path cannot be judged; run the check again", again.Error)
			return r
		}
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
		// The server chose a classical group: it may still support a
		// post-quantum one and just prefer its own order.
		r.Verdict = CompatOK
		pq := attempt(ctx, t, pqGroups, tls.VersionTLS13)
		r.PQOnly = &pq
		switch {
		case !pq.OK && !pq.inconclusive && r.Large.Version != "" && r.Large.Version != tls.VersionName(tls.VersionTLS13):
			// Post-quantum key exchange exists only in TLS 1.3: enabling
			// the group alone changes nothing.
			r.Summary = fmt.Sprintf("the path carries a %d-byte post-quantum ClientHello, but the server negotiated %s: post-quantum key exchange needs TLS 1.3. Enable TLS 1.3 on the server first, then X25519MLKEM768, and check again",
				r.Large.ClientHelloBytes, r.Large.Version)
		case pq.OK:
			r.Summary = fmt.Sprintf("the path carries a %d-byte post-quantum ClientHello; the server supports %s but prefers %s, "+
				"so clients get post-quantum key exchange only if they offer nothing else: put %s first in the server's group order",
				r.Large.ClientHelloBytes, pq.Group, r.Large.Group, pq.Group)
		case pq.inconclusive:
			r.Summary = fmt.Sprintf("the path carries a %d-byte post-quantum ClientHello; the server chose %s, and whether it supports post-quantum key exchange at all is unknown (the follow-up check did not finish: %s)",
				r.Large.ClientHelloBytes, r.Large.Group, pq.Error)
		default:
			r.Summary = fmt.Sprintf("the path carries a %d-byte post-quantum ClientHello, but the server does not offer post-quantum key exchange (it chose %s): enabling it on the server is safe for this path",
				r.Large.ClientHelloBytes, r.Large.Group)
		}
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

// Offer modes for Rehearse.
const (
	OfferPostQuantumOnly = "post-quantum-only" // only ML-KEM groups, TLS 1.3: as if classical key exchange were switched off
	OfferClassicalOnly   = "classical-only"    // only X25519 and the NIST curves: as if ML-KEM were switched off
	OfferModernOnly      = "modern-only"       // TLS 1.2 and 1.3 with secure suites only: as if legacy TLS were switched off
)

// Rehearse makes one handshake offering only what a scenario leaves: it
// answers "would this endpoint still work if the other algorithms were
// switched off?" without changing the endpoint. A crypto-agility rehearsal
// (rewrap rehearsal) uses it.
func Rehearse(ctx context.Context, t Target, mode string) (Attempt, error) {
	switch mode {
	case OfferPostQuantumOnly:
		return attempt(ctx, t, pqGroups, tls.VersionTLS13), nil
	case OfferClassicalOnly:
		return attempt(ctx, t, classicalGroups, tls.VersionTLS12), nil
	case OfferModernOnly:
		a := attemptSuites(ctx, t, append(append([]tls.CurveID{}, pqGroups...), classicalGroups...), tls.VersionTLS12, secureSuites())
		return a, nil
	}
	return Attempt{}, fmt.Errorf("netscan: unknown offer mode %q", mode)
}

func secureSuites() []uint16 {
	var ids []uint16
	for _, s := range tls.CipherSuites() {
		ids = append(ids, s.ID)
	}
	return ids
}
