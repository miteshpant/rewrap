package netscan

// Adversarial tests: endpoints that lie, stall, flood or carry secrets.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

// shortTimeout makes probes give up quickly for the length of a test.
func shortTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	old := Timeout
	Timeout = d
	t.Cleanup(func() { Timeout = old })
}

// rawServer runs h on every connection to a local listener.
func rawServer(t *testing.T, h func(n int, c net.Conn)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	var n int32
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			i := int(atomic.AddInt32(&n, 1))
			go func() { defer c.Close(); h(i, c) }()
		}
	}()
	return l.Addr().String()
}

func kexInitPacket(lists []string) []byte {
	p := []byte{20}
	p = append(p, make([]byte, 16)...)
	for _, l := range lists {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(len(l)))
		p = append(p, b[:]...)
		p = append(p, l...)
	}
	p = append(p, 0, 0, 0, 0, 0)
	pad := 8 - (len(p)+5)%8
	if pad < 4 {
		pad += 8
	}
	pkt := make([]byte, 5)
	binary.BigEndian.PutUint32(pkt, uint32(len(p)+pad+1))
	pkt[4] = byte(pad)
	pkt = append(pkt, p...)
	return append(pkt, make([]byte, pad)...)
}

func fakeSSH(t *testing.T, preamble, banner string, lists []string) string {
	return "ssh://" + rawServer(t, func(_ int, c net.Conn) {
		c.Write([]byte(preamble + banner))
		c.Write(kexInitPacket(lists))
		time.Sleep(200 * time.Millisecond)
	})
}

func sshLists(kex, hostKeys string) []string {
	return []string{kex, hostKeys, "aes256-gcm@openssh.com", "aes256-gcm@openssh.com", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""}
}

// A server that sends "SSH-2.0-" and then never ends the line must not
// make the probe buffer without bound (it used to read until the timeout,
// gigabytes on a fast link).
func TestSSHBannerFloodIsBounded(t *testing.T) {
	shortTimeout(t, 5*time.Second)
	var sent int64
	addr := rawServer(t, func(_ int, c net.Conn) {
		c.Write([]byte("SSH-2.0-"))
		buf := []byte(strings.Repeat("A", 64<<10))
		for {
			n, err := c.Write(buf)
			atomic.AddInt64(&sent, int64(n))
			if err != nil {
				return
			}
		}
	})
	start := time.Now()
	tg, _ := ParseTarget("ssh://" + addr)
	_, err := Probe(context.Background(), tg, scan.Options{})
	if err == nil || !strings.Contains(err.Error(), "longer than") {
		t.Fatalf("flooding banner: err = %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("probe waited for the timeout instead of stopping at the line limit (%v)", time.Since(start))
	}
}

// Endless pre-banner lines stop at the line budget, not the timeout.
func TestSSHEndlessPreBannerLines(t *testing.T) {
	shortTimeout(t, 5*time.Second)
	addr := rawServer(t, func(_ int, c net.Conn) {
		line := []byte(strings.Repeat("x", 1000) + "\r\n")
		for {
			if _, err := c.Write(line); err != nil {
				return
			}
		}
	})
	tg, _ := ParseTarget("ssh://" + addr)
	start := time.Now()
	if _, err := Probe(context.Background(), tg, scan.Options{}); err == nil || !strings.Contains(err.Error(), "no version banner") {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("took %v", time.Since(start))
	}
}

// RFC 4253 lets a server send other lines before its version; 25 of them
// used to exceed a 20-line limit.
func TestSSHManyPreBannerLines(t *testing.T) {
	f := probe(t, fakeSSH(t, strings.Repeat("hello\r\n", 25), "SSH-2.0-OpenSSH_9.9\r\n", sshLists("mlkem768x25519-sha256", "ssh-ed25519")))
	if f.Labels["pq_key_exchange"] != "yes" {
		t.Fatalf("labels %+v", f.Labels)
	}
}

// Terminal escapes and markup in a banner must not reach reports raw.
func TestSSHBannerControlCharactersRemoved(t *testing.T) {
	f := probe(t, fakeSSH(t, "", "SSH-2.0-OpenSSH_9.9 \x1b[31mPWNED\x1b[0m\x07 \u202eevil\r\n", sshLists("curve25519-sha256\x1b[2J", "ssh-ed25519")))
	b, _ := json.Marshal(f)
	for _, bad := range []string{"\x1b", "\x07", "\u202e", `\u001b`, `\u0007`, `\u202e`} {
		if strings.Contains(string(b), bad) || strings.Contains(f.Detail, bad) {
			t.Fatalf("control character %q in finding: %s", bad, b)
		}
	}
	if !strings.Contains(f.Labels["banner"], "OpenSSH_9.9") {
		t.Fatalf("banner %q", f.Labels["banner"])
	}
}

// A server offering only host certificates, or a host key type Rewrap does
// not know, used to get no host key algorithm at all and could rate "none".
func TestSSHHostCertificatesAndUnknownHostKeys(t *testing.T) {
	f := probe(t, fakeSSH(t, "", "SSH-2.0-OpenSSH_9.9\r\n", sshLists("mlkem768x25519-sha256",
		"rsa-sha2-512-cert-v01@openssh.com,ssh-rsa-cert-v01@openssh.com")))
	if !strings.Contains(names(f), "RSA signature") || f.Risk == algo.RiskNone || !f.QuantumVulnerable {
		t.Fatalf("host certificates: risk %v, algorithms %s", f.Risk, names(f))
	}
	f = probe(t, fakeSSH(t, "", "SSH-2.0-X\r\n", sshLists("mlkem768x25519-sha256", "ssh-frobnicate")))
	if f.Risk == algo.RiskNone || !strings.Contains(names(f), "ssh-frobnicate") {
		t.Fatalf("unknown host key: risk %v, algorithms %s", f.Risk, names(f))
	}
	f = probe(t, fakeSSH(t, "", "SSH-2.0-X\r\n", sshLists("mlkem768x25519-sha256", "sk-ecdsa-sha2-nistp256@openssh.com,ecdsa-sha2-nistp384-cert-v01@openssh.com")))
	if !strings.Contains(names(f), "ECDSA-P256") || !strings.Contains(names(f), "ECDSA-P384") {
		t.Fatalf("security-key and certificate types: %s", names(f))
	}
}

// classicalTLS is a TLS server that offers no post-quantum group.
func classicalTLSConfig(t *testing.T) *tls.Config {
	c := testTLSConfig(t)
	c.CurvePreferences = []tls.CurveID{tls.X25519}
	return c
}

// A server that answers the first handshake and then stops answering:
// the follow-up checks did not finish, so their answer is unknown, not "no".
func TestTLSFollowUpTimeoutsAreUnknown(t *testing.T) {
	shortTimeout(t, 400*time.Millisecond)
	cfg := classicalTLSConfig(t)
	addr := rawServer(t, func(n int, c net.Conn) {
		if n == 1 {
			s := tls.Server(c, cfg)
			s.Handshake()
			time.Sleep(100 * time.Millisecond)
			return
		}
		time.Sleep(3 * time.Second) // tarpit
	})
	f := probe(t, "tls://"+addr)
	if f.Labels["pq_key_exchange"] != "unknown" || f.Labels["legacy_versions"] != "unknown" {
		t.Fatalf("timed-out checks reported as answers: %+v", f.Labels)
	}
	for _, c := range []string{"post_quantum_support", "legacy_versions", "weak_suites"} {
		if !strings.Contains(f.Labels["not_assessed"], c) {
			t.Fatalf("not_assessed %q lacks %s", f.Labels["not_assessed"], c)
		}
	}
	if !strings.Contains(f.Detail, "not assessed") || !f.QuantumVulnerable {
		t.Fatalf("detail %q", f.Detail)
	}
}

// A server that refuses (rather than ignores) the follow-ups still gets a
// definite "no".
func TestTLSRefusalsStayNo(t *testing.T) {
	f := probe(t, tlsServer(t, func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} }))
	if f.Labels["pq_key_exchange"] != "no" || f.Labels["legacy_versions"] != "no" || f.Labels["not_assessed"] != "" {
		t.Fatalf("labels %+v", f.Labels)
	}
}

// A port that accepts connections and never speaks used to cost three full
// timeouts; it now costs at most two.
func TestTLSTarpitGivesUpSooner(t *testing.T) {
	shortTimeout(t, 300*time.Millisecond)
	addr := rawServer(t, func(int, net.Conn) { time.Sleep(3 * time.Second) })
	tg, _ := ParseTarget("tls://" + addr)
	start := time.Now()
	if _, err := Probe(context.Background(), tg, scan.Options{}); err == nil {
		t.Fatal("tarpit probed successfully")
	}
	if d := time.Since(start); d > 750*time.Millisecond {
		t.Fatalf("tarpit took %v (timeout 300ms)", d)
	}
}

// Post-quantum key exchange needs TLS 1.3: a TLS 1.2-only server must be
// told to enable TLS 1.3 first.
func TestTLS12OnlyAdviceSaysTLS13First(t *testing.T) {
	f := probe(t, tlsServer(t, func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 }))
	if f.Labels["tls13"] != "no" {
		t.Fatalf("labels %+v", f.Labels)
	}
	found := false
	for _, a := range f.Algorithms {
		if a.Kind == algo.Asymmetric && strings.Contains(a.Advice, "enable TLS 1.3 first") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no TLS 1.3 advice: %+v", f.Algorithms)
	}
	// A TLS 1.3 server keeps the usual advice.
	f = probe(t, tlsServer(t, func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} }))
	if f.Labels["tls13"] != "" {
		t.Fatalf("TLS 1.3 server labelled %+v", f.Labels)
	}
}

// Database passwords in a target must not reach the report: not in the
// source, not in errors, not when the URL does not even parse.
func TestTargetCredentialsNeverReported(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := l.Addr().String()
	l.Close()
	targets := []string{
		"tls+postgres://alice:S3cretPW@" + dead + "/db?sslpassword=K3yPass",
		"tls+mysql://bob:Hunter%32Two@" + dead,
		"tls+postgres://carol:Bad%zzPW1@" + dead, // does not parse
		"ssh://dave:SshPW77@" + dead,
	}
	res := Scan(context.Background(), targets, scan.Options{}, 2)
	res2 := Scan(context.Background(), targets[:1], scan.Options{}, 1)
	for _, r := range []*scan.Result{res, res2} {
		b, _ := json.Marshal(r)
		for _, secret := range []string{"S3cretPW", "K3yPass", "Hunter", "Bad%zzPW1", "zzPW1", "SshPW77"} {
			if strings.Contains(string(b), secret) {
				t.Fatalf("secret %q in report: %s", secret, b)
			}
		}
		if r.Summary.Errors == 0 {
			t.Fatalf("expected errors: %s", b)
		}
	}
	if !strings.Contains(res2.Source, "alice") || !strings.Contains(res2.Source, dead) {
		t.Fatalf("source lost its host: %q", res2.Source)
	}
}

// Every probe of one endpoint goes to the address resolved first, which
// is recorded; an explicit SNI is sent and checked.
func TestResolvedAddressAndSNI(t *testing.T) {
	var gotSNI atomic.Value
	gotSNI.Store("")
	cfg := classicalTLSConfig(t)
	cfg.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		if h.ServerName != "" {
			gotSNI.Store(h.ServerName)
		}
		return nil, nil
	}
	addr := rawServer(t, func(_ int, c net.Conn) {
		s := tls.Server(c, cfg)
		s.Handshake()
		time.Sleep(50 * time.Millisecond)
	})
	_, port, _ := net.SplitHostPort(addr)
	f := probe(t, "tls://localhost:"+port)
	if a := f.Labels["address"]; a != "127.0.0.1" && a != "::1" {
		t.Fatalf("address label %q", a)
	}
	if gotSNI.Load() != "localhost" {
		t.Fatalf("SNI %q", gotSNI.Load())
	}
	f = probe(t, "tls://"+addr+"?sni=www.example.test")
	if gotSNI.Load() != "www.example.test" || f.Labels["sni"] != "www.example.test" || !strings.Contains(f.Location, "sni=www.example.test") {
		t.Fatalf("sni: server saw %q, finding %s %+v", gotSNI.Load(), f.Location, f.Labels)
	}
}

// A server that answers the first handshake and then stops answering used
// to be reported as a path that breaks post-quantum ClientHellos.
func TestCompatServerThatGoesAwayIsNotABrokenPath(t *testing.T) {
	shortTimeout(t, 400*time.Millisecond)
	cfg := classicalTLSConfig(t)
	addr := rawServer(t, func(n int, c net.Conn) {
		if n == 1 {
			s := tls.Server(c, cfg)
			s.Handshake()
			time.Sleep(50 * time.Millisecond)
			return
		}
		time.Sleep(3 * time.Second)
	})
	r := Compat(context.Background(), target(t, "tls://"+addr))
	if r.Verdict == CompatBroken || r.Verdict != CompatUnreachable || !strings.Contains(r.Summary, "stopped answering") {
		t.Fatalf("%+v", r)
	}
}

// The follow-up post-quantum-only check timing out leaves support unknown.
func TestCompatPQOnlyTimeoutIsUnknown(t *testing.T) {
	shortTimeout(t, 400*time.Millisecond)
	cfg := classicalTLSConfig(t)
	addr := rawServer(t, func(n int, c net.Conn) {
		if n <= 2 {
			s := tls.Server(c, cfg)
			s.Handshake()
			time.Sleep(50 * time.Millisecond)
			return
		}
		time.Sleep(3 * time.Second)
	})
	r := Compat(context.Background(), target(t, "tls://"+addr))
	if r.Verdict != CompatOK || strings.Contains(r.Summary, "does not offer") || !strings.Contains(r.Summary, "unknown") {
		t.Fatalf("%+v", r)
	}
}

// Logs write post-quantum groups in many spellings; a spelling Rewrap did
// not know used to be counted as a classical key exchange.
func TestPassiveGroupSpellings(t *testing.T) {
	csv := `destination,version,curve
a.test,TLSv1.3,0x11eb
b.test,TLSv1.3,0x11ec
c.test,TLSv1.3,X25519Kyber768Draft00
d.test,TLSv1.3,x25519_mlkem768
e.test,TLSv1.3,4588
f.test,TLSv1.3,0x6399
g.test,TLSv1.3,ffdhe2048
h.test,TLSv1.3,unknown-4588
i.test,TLSv1.3,X25519MLKEM768 (0x11EC)
j.test,TLSv1.3,0x0201
k.test,TLSv1.3,0x001d
l.test,TLSv1.3,0xfe31
m.test,TLSv1.3,SecP256r1MLKEM768 (0x11eb)
`
	o := NewObserver()
	if err := o.Read("fw.csv", strings.NewReader(csv)); err != nil {
		t.Fatal(err)
	}
	res := o.Result("fw.csv", scan.Options{SecrecyYears: 10})
	want := map[string]string{"a.test": "yes", "b.test": "yes", "c.test": "yes", "d.test": "yes", "e.test": "yes", "f.test": "yes",
		"g.test": "no", "h.test": "yes", "i.test": "yes", "j.test": "yes", "k.test": "no", "l.test": "unknown", "m.test": "yes"}
	got := map[string]bool{}
	for _, f := range res.Findings {
		host := strings.TrimPrefix(strings.Split(f.Location, ":")[1], "//")
		got[host] = true
		if w, ok := want[host]; ok && f.Labels["pq_key_exchange"] != w {
			t.Errorf("%s: pq_key_exchange %q, want %q (%+v)", host, f.Labels["pq_key_exchange"], w, f.Labels)
		}
		if host == "l.test" && (f.Labels["unknown_groups"] == "" || f.Risk == algo.RiskNone) {
			t.Errorf("unknown group not reported: %+v risk %v", f.Labels, f.Risk)
		}
	}
	for h := range want {
		if !got[h] {
			t.Errorf("no finding for %s", h)
		}
	}
}

func scanOpts() scan.Options { return scan.Options{SecrecyYears: 10} }

// Intermediate certificates are inventoried too: an RSA intermediate under
// an ECDSA leaf is reported, with chain_keys.
func TestTLSIntermediateKeys(t *testing.T) {
	caKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Intermediate"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "leaf.test"}, DNSNames: []string{"leaf.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	f := probe(t, tlsServer(t, func(c *tls.Config) {
		c.Certificates = []tls.Certificate{{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey}}
	}))
	if f.Labels["chain_keys"] != "RSA-2048 signature" || !strings.Contains(names(f), "RSA-2048 signature") || !strings.Contains(names(f), "ECDSA-P-256") {
		t.Fatalf("chain: %+v (%s)", f.Labels, names(f))
	}
}
