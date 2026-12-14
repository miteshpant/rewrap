package netscan

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

func tlsServer(t *testing.T, mutate func(*tls.Config)) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = &tls.Config{}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	if mutate != nil {
		mutate(srv.TLS)
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return "tls://" + strings.TrimPrefix(srv.URL, "https://")
}

func names(f *scan.Finding) string {
	var n []string
	for _, a := range f.Algorithms {
		n = append(n, a.Name)
	}
	return strings.Join(n, ",")
}

func probe(t *testing.T, target string) *scan.Finding {
	t.Helper()
	tg, err := ParseTarget(target)
	if err != nil {
		t.Fatal(err)
	}
	f, err := Probe(context.Background(), tg, scan.Options{SecrecyYears: 10})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestParseTarget(t *testing.T) {
	cases := map[string]Target{
		"tls://example.com":      {Scheme: "tls", Host: "example.com", Port: "443"},
		"tls://example.com:8443": {Scheme: "tls", Host: "example.com", Port: "8443"},
		"ssh://git.example.com":  {Scheme: "ssh", Host: "git.example.com", Port: "22"},
		"https://example.com":    {Scheme: "tls", Host: "example.com", Port: "443"},
		"example.com:993":        {Scheme: "tls", Host: "example.com", Port: "993"},
		"tls+postgres://db1":     {Scheme: "tls", Proto: "postgres", Host: "db1", Port: "5432"},
		"tls+mysql://db2:3307":   {Scheme: "tls", Proto: "mysql", Host: "db2", Port: "3307"},
		"tls://[::1]:443":        {Scheme: "tls", Host: "::1", Port: "443"},
	}
	for in, want := range cases {
		got, err := ParseTarget(in)
		if err != nil || got != want {
			t.Errorf("ParseTarget(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "ftp://x", "tls://"} {
		if _, err := ParseTarget(bad); err == nil {
			t.Errorf("ParseTarget(%q) accepted", bad)
		}
	}
}

func TestTLSWithPostQuantumKeyExchange(t *testing.T) {
	f := probe(t, tlsServer(t, nil))
	if f.Format != FormatTLS || f.Labels["pq_key_exchange"] != "yes" || !strings.Contains(names(f), "X25519MLKEM768") {
		t.Fatalf("modern server: %+v (%s)", f.Labels, names(f))
	}
	if f.Labels["version"] != "TLS 1.3" || f.Labels["legacy_versions"] != "no" {
		t.Fatalf("labels %v", f.Labels)
	}
	// The certificate signature is still classical, so the endpoint is not
	// fully post-quantum, but key exchange is: no critical risk.
	if f.Risk >= algo.RiskCritical {
		t.Fatalf("PQ key exchange should not be critical: %v (%s)", f.Risk, f.Detail)
	}
}

func TestTLSClassicalOnly(t *testing.T) {
	f := probe(t, tlsServer(t, func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} }))
	if f.Labels["pq_key_exchange"] != "no" || !f.QuantumVulnerable || f.Risk != algo.RiskCritical {
		t.Fatalf("classical-only server: %+v risk=%v (%s)", f.Labels, f.Risk, names(f))
	}
	if !strings.Contains(f.Advice, "X25519MLKEM768") {
		t.Fatalf("advice should say how to fix: %q", f.Advice)
	}
}

func TestTLSLegacyVersions(t *testing.T) {
	f := probe(t, tlsServer(t, func(c *tls.Config) { c.MinVersion = tls.VersionTLS10 }))
	if f.Labels["legacy_versions"] != "yes" || !strings.Contains(names(f), "TLS 1.0") || !strings.Contains(names(f), "TLS 1.1") || f.Risk != algo.RiskCritical {
		t.Fatalf("legacy server: %+v (%s)", f.Labels, names(f))
	}
}

func sshServer(t *testing.T, kex []string) string {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	cfg := &ssh.ServerConfig{NoClientAuth: true, Config: ssh.Config{KeyExchanges: kex}}
	cfg.AddHostKey(signer)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { ssh.NewServerConn(c, cfg); c.Close() }()
		}
	}()
	return "ssh://" + l.Addr().String()
}

func TestSSHWithMLKEM(t *testing.T) {
	f := probe(t, sshServer(t, []string{"mlkem768x25519-sha256", "curve25519-sha256"}))
	if f.Format != FormatSSH || f.Labels["pq_key_exchange"] != "yes" || !strings.Contains(f.Labels["banner"], "SSH-2.0") {
		t.Fatalf("ssh: %+v", f.Labels)
	}
	if !strings.Contains(names(f), "Ed25519") {
		t.Fatalf("host key algorithm missing: %s", names(f))
	}
}

func TestSSHClassicalAndWeak(t *testing.T) {
	f := probe(t, sshServer(t, []string{"curve25519-sha256", "diffie-hellman-group1-sha1"}))
	if f.Labels["pq_key_exchange"] != "no" || !f.QuantumVulnerable || f.Risk != algo.RiskCritical {
		t.Fatalf("classical ssh: %+v risk=%v", f.Labels, f.Risk)
	}
	if !strings.Contains(f.Detail, "diffie-hellman-group1-sha1") {
		t.Fatalf("weak kex not reported: %q", f.Detail)
	}
}

func TestScanManyTargetsAndUnreachable(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := l.Addr().String()
	l.Close()
	res := Scan(context.Background(), []string{tlsServer(t, nil), "tls://" + dead}, scan.Options{SecrecyYears: 5}, 4)
	if res.Summary.Objects != 2 || res.Summary.Findings != 1 || res.Summary.Errors != 1 || len(res.ErrorList) != 1 {
		t.Fatalf("summary %+v errors %v", res.Summary, res.ErrorList)
	}
	if res.Score < 0 || res.Score > 100 || res.Source == "" {
		t.Fatalf("result %+v", res)
	}
}

// A server that supports the hybrid group but picks X25519 whenever a
// client also offers it gives real clients (browsers offer both) classical
// key exchange: it is not post-quantum.
func TestTLSPreferringClassicalIsNotPostQuantum(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	base := srv.TLS.Clone()
	// Picks X25519 whenever the client offers it, like many servers.
	srv.TLS.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		cc := base.Clone()
		for _, g := range hello.SupportedCurves {
			if g == tls.X25519 {
				cc.CurvePreferences = []tls.CurveID{tls.X25519}
			}
		}
		return cc, nil
	}
	f := probe(t, "tls://"+strings.TrimPrefix(srv.URL, "https://"))
	if f.Labels["pq_key_exchange"] == "yes" || !f.QuantumVulnerable || f.Risk < algo.RiskHigh {
		t.Fatalf("server preferring classical reported as post-quantum: %+v risk=%v", f.Labels, f.Risk)
	}
	if f.Labels["pq_key_exchange"] != "supported, not preferred" || !strings.Contains(f.Advice, "prefer") {
		t.Fatalf("labels %+v advice %q", f.Labels, f.Advice)
	}
}

func TestTLSWeakSuitesAreFound(t *testing.T) {
	f := probe(t, tlsServer(t, func(c *tls.Config) {
		c.MinVersion, c.MaxVersion = tls.VersionTLS10, tls.VersionTLS12
		c.CipherSuites = []uint16{tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, tls.TLS_RSA_WITH_AES_128_CBC_SHA}
	}))
	n := names(f)
	if f.Labels["legacy_versions"] != "yes" || !strings.Contains(n, "3DES") || !strings.Contains(f.Labels["weak_suites"], "TLS_RSA_WITH_3DES_EDE_CBC_SHA") {
		t.Fatalf("TLS 1.0 + 3DES + RSA key transport server looks clean: %+v (%s)", f.Labels, n)
	}
}

func TestSSHUnknownKexAndWeakMACs(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	cfg := &ssh.ServerConfig{NoClientAuth: true, Config: ssh.Config{
		KeyExchanges: []string{"diffie-hellman-group-exchange-sha256"},
		Ciphers:      []string{"aes128-ctr"},
		MACs:         []string{"hmac-sha1"},
	}}
	cfg.AddHostKey(signer)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { ssh.NewServerConn(c, cfg); c.Close() }()
		}
	}()
	f := probe(t, "ssh://"+l.Addr().String())
	n := names(f)
	if !f.QuantumVulnerable || !strings.Contains(n, "diffie-hellman-group-exchange-sha256") || f.Labels["pq_key_exchange"] != "no" {
		t.Fatalf("unrecognised classical key exchange not reported: %s %+v", n, f.Labels)
	}
	if !strings.Contains(f.Labels["macs"], "hmac-sha1") || !strings.Contains(n, "hmac-sha1") {
		t.Fatalf("weak MAC not reported: %s %+v", n, f.Labels)
	}
}
