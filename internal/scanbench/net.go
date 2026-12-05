package scanbench

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/miteshpant/rewrap/pkg/scan"
)

// Endpoint is a local TLS or SSH server with a known configuration. Props
// holds the true answer to each question the benchmark asks about it.
type Endpoint struct {
	Target   string          `json:"target"`
	Category string          `json:"category"` // TLS endpoints, SSH endpoints
	Note     string          `json:"note"`
	Props    map[string]bool `json:"properties"`
}

// Questions the benchmark asks about every endpoint of a category.
var (
	TLSProps = []string{"post-quantum key exchange chosen", "post-quantum key exchange supported but not chosen", "TLS 1.0/1.1 accepted", "insecure cipher suites accepted"}
	SSHProps = []string{"post-quantum key exchange offered", "weak algorithms offered"}
)

// StartEndpoints starts the servers and returns them with a function that
// stops them. RSA key-exchange suites need GODEBUG=tlsrsakex=1 in the
// process that runs this (the benchmark test sets it).
func StartEndpoints() ([]Endpoint, func(), error) {
	var stops []func()
	stop := func() {
		for _, s := range stops {
			s()
		}
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, stop, err
	}
	g := &gen{}
	ecCert := tls.Certificate{Certificate: [][]byte{cert(g, ec, &ec.PublicKey, "localhost", time.Now().AddDate(1, 0, 0))}, PrivateKey: ec}
	rsaCert := tls.Certificate{Certificate: [][]byte{cert(g, rk, &rk.PublicKey, "localhost", time.Now().AddDate(1, 0, 0))}, PrivateKey: rk}
	if g.err != nil {
		return nil, stop, g.err
	}

	tlsServers := []struct {
		note  string
		cfg   *tls.Config
		props []string
	}{
		{"TLS 1.3, X25519MLKEM768 only", &tls.Config{Certificates: []tls.Certificate{ecCert}, MinVersion: tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}, []string{TLSProps[0]}},
		// Go 1.24+ ignores the order of CurvePreferences and always picks
		// the hybrid when both sides support it, so a Go server cannot play
		// "supported but not chosen"; pkg/netscan's unit tests cover that.
		{"TLS 1.2-1.3, X25519 and X25519MLKEM768", &tls.Config{Certificates: []tls.Certificate{ecCert}, MinVersion: tls.VersionTLS12,
			CurvePreferences: []tls.CurveID{tls.X25519, tls.X25519MLKEM768}}, []string{TLSProps[0]}},
		{"TLS 1.2-1.3, classical groups only", &tls.Config{Certificates: []tls.Certificate{ecCert}, MinVersion: tls.VersionTLS12,
			CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}, nil},
		// A deliberately outdated test server: the benchmark checks that the
		// scanner reports TLS 1.0/1.1.
		{"TLS 1.0-1.2, classical groups", &tls.Config{Certificates: []tls.Certificate{ecCert}, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12, //rewrap:ignore go-tls-old-version benchmark server
			CurvePreferences: []tls.CurveID{tls.X25519}}, []string{TLSProps[2]}},
		{"TLS 1.2 with RSA key transport suites", &tls.Config{Certificates: []tls.Certificate{rsaCert}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
			CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_128_CBC_SHA}}, []string{TLSProps[3]}},
	}
	var eps []Endpoint
	for _, s := range tlsServers {
		ln, err := tls.Listen("tcp", "127.0.0.1:0", s.cfg)
		if err != nil {
			return nil, stop, err
		}
		stops = append(stops, func() { ln.Close() })
		go serveTLS(ln)
		eps = append(eps, Endpoint{Target: "tls://" + ln.Addr().String(), Category: "TLS endpoints", Note: s.note, Props: props(TLSProps, s.props)})
	}

	_, edHost, _ := ed25519.GenerateKey(rand.Reader)
	edSigner, err := ssh.NewSignerFromKey(edHost)
	if err != nil {
		return nil, stop, err
	}
	rsaSigner, err := ssh.NewSignerFromKey(rk)
	if err != nil {
		return nil, stop, err
	}
	sha2MACs := []string{"hmac-sha2-256-etm@openssh.com", "hmac-sha2-256"}
	sshServers := []struct {
		note   string
		kex    []string
		signer ssh.Signer
		macs   []string
		props  []string
	}{
		{"mlkem768x25519-sha256 and curve25519-sha256, Ed25519 host key",
			[]string{ssh.KeyExchangeMLKEM768X25519, ssh.KeyExchangeCurve25519}, edSigner, sha2MACs, []string{SSHProps[0]}},
		{"curve25519-sha256 and ecdh-sha2-nistp256 only, Ed25519 host key",
			[]string{ssh.KeyExchangeCurve25519, ssh.KeyExchangeECDHP256}, edSigner, sha2MACs, nil},
		// Go's default MAC list includes hmac-sha1, as many servers' do.
		{"curve25519-sha256, Ed25519 host key, default MACs (include hmac-sha1)",
			[]string{ssh.KeyExchangeCurve25519}, edSigner, nil, []string{SSHProps[1]}},
		{"diffie-hellman-group14-sha1, RSA host key",
			[]string{"diffie-hellman-group14-sha1"}, rsaSigner, sha2MACs, []string{SSHProps[1]}},
	}
	for _, s := range sshServers {
		cfg := &ssh.ServerConfig{NoClientAuth: true, Config: ssh.Config{KeyExchanges: s.kex, MACs: s.macs}}
		cfg.AddHostKey(s.signer)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, stop, err
		}
		stops = append(stops, func() { ln.Close() })
		go serveSSH(ln, cfg)
		eps = append(eps, Endpoint{Target: "ssh://" + ln.Addr().String(), Category: "SSH endpoints", Note: s.note, Props: props(SSHProps, s.props)})
	}
	return eps, stop, nil
}

func props(all, true_ []string) map[string]bool {
	m := map[string]bool{}
	for _, p := range all {
		m[p] = false
	}
	for _, p := range true_ {
		if _, ok := m[p]; !ok {
			panic(fmt.Sprintf("unknown property %q", p))
		}
		m[p] = true
	}
	return m
}

func serveTLS(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			c.SetDeadline(time.Now().Add(10 * time.Second))
			if tc, ok := c.(*tls.Conn); ok {
				tc.Handshake()
			}
		}()
	}
}

func serveSSH(ln net.Listener, cfg *ssh.ServerConfig) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			c.SetDeadline(time.Now().Add(10 * time.Second))
			if sc, chans, reqs, err := ssh.NewServerConn(c, cfg); err == nil {
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					ch.Reject(ssh.Prohibited, "benchmark")
				}
				sc.Close()
			}
		}()
	}
}

// Answers reads the scanner's answers to the endpoint questions from what
// Rewrap reports for a TLS or SSH finding: its labels, and for SSH the
// weak-algorithm note in its detail.
func Answers(category string, f *scan.Finding) map[string]bool {
	l := f.Labels
	if category == "SSH endpoints" {
		return map[string]bool{
			SSHProps[0]: l["pq_key_exchange"] == "yes",
			SSHProps[1]: strings.Contains(f.Detail, "weak algorithms offered"),
		}
	}
	return map[string]bool{
		TLSProps[0]: l["pq_key_exchange"] == "yes",
		TLSProps[1]: l["pq_key_exchange"] == "supported, not preferred",
		TLSProps[2]: l["legacy_versions"] == "yes",
		TLSProps[3]: l["weak_suites"] != "",
	}
}
