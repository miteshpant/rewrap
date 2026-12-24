// Package netscan inventories cryptography on network endpoints: TLS
// servers (protocol versions, cipher suites, key exchange including hybrid
// post-quantum groups, certificates) and SSH servers (key exchange, host
// keys, ciphers offered in KEXINIT).
//
// Network traffic is the main "harvest now, decrypt later" target, so the
// key question per endpoint is whether it can negotiate a post-quantum key
// exchange.
package netscan

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

// Formats reported.
const (
	FormatTLS = "TLS endpoint"
	FormatSSH = "SSH endpoint"
)

// DefaultTimeout is the per-connection timeout unless a command sets one.
const DefaultTimeout = 8 * time.Second

// Timeout bounds each connection.
var Timeout = DefaultTimeout

// Target is one endpoint.
type Target struct {
	Scheme string // "tls" or "ssh"
	Proto  string // for TLS inside a database protocol: "postgres" or "mysql"
	Host   string
	Port   string
	// SNI, when set, is the server name sent in the TLS handshake and
	// checked against the certificate instead of Host: for probing a
	// virtual host by IP address (tls://192.0.2.7?sni=www.example.com).
	SNI string
	// addr is the address Host resolved to; every probe of the endpoint
	// connects there (see pin).
	addr string
}

func (t Target) String() string {
	s := t.Scheme
	if t.Proto != "" {
		s += "+" + t.Proto
	}
	s += "://" + net.JoinHostPort(t.Host, t.Port)
	if t.SNI != "" {
		s += "?sni=" + url.QueryEscape(t.SNI)
	}
	return s
}

// ParseTarget accepts tls://host[:port], ssh://host[:port], https://host,
// host:port (TLS), the database forms tls+postgres:// and tls+mysql://, and
// the STARTTLS forms tls+smtp://, tls+imap://, tls+pop3:// and tls+ldap://.
func ParseTarget(s string) (Target, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Target{}, errors.New("netscan: empty target")
	}
	if !strings.Contains(s, "://") {
		s = "tls://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return Target{}, err
	}
	t := Target{Host: u.Hostname(), Port: u.Port(), SNI: u.Query().Get("sni")}
	switch u.Scheme {
	case "tls", "https":
		t.Scheme = "tls"
		if t.Port == "" {
			t.Port = "443"
		}
	case "ssh":
		t.Scheme = "ssh"
		if t.Port == "" {
			t.Port = "22"
		}
	case "tls+postgres", "tls+postgresql":
		t.Scheme, t.Proto = "tls", "postgres"
		if t.Port == "" {
			t.Port = "5432"
		}
	case "tls+mysql":
		t.Scheme, t.Proto = "tls", "mysql"
		if t.Port == "" {
			t.Port = "3306"
		}
	case "tls+smtp", "tls+imap", "tls+pop3", "tls+ldap":
		t.Scheme, t.Proto = "tls", strings.TrimPrefix(u.Scheme, "tls+")
		if t.Port == "" {
			t.Port = map[string]string{"smtp": "25", "imap": "143", "pop3": "110", "ldap": "389"}[t.Proto]
		}
	default:
		return Target{}, fmt.Errorf("netscan: unsupported scheme %q (tls://, ssh://, tls+postgres://, tls+mysql://, tls+smtp://, tls+imap://, tls+pop3://, tls+ldap://)", u.Scheme)
	}
	if t.Host == "" {
		return Target{}, fmt.Errorf("netscan: no host in %q", s)
	}
	return t, nil
}

// IsTarget reports whether a scan location is a network endpoint.
func IsTarget(loc string) bool {
	for _, p := range []string{"tls://", "ssh://", "https://", "tls+postgres://", "tls+postgresql://", "tls+mysql://", "tls+smtp://", "tls+imap://", "tls+pop3://", "tls+ldap://"} {
		if strings.HasPrefix(loc, p) {
			return true
		}
	}
	return false
}

// Probe inspects one endpoint. A host name is resolved once and every
// connection of the probe goes to that address, recorded in the "address"
// label.
func Probe(ctx context.Context, t Target, o scan.Options) (*scan.Finding, error) {
	if t.Scheme == "tls" {
		var err error
		if t, err = pin(ctx, t); err != nil {
			return nil, err
		}
	}
	switch t.Scheme {
	case "tls":
		return probeTLS(ctx, t, o)
	case "ssh":
		return probeSSH(ctx, t, o)
	}
	return nil, fmt.Errorf("netscan: unsupported scheme %q", t.Scheme)
}

// Scan probes targets concurrently and returns a scan result.
func Scan(ctx context.Context, targets []string, o scan.Options, workers int) *scan.Result {
	if workers <= 0 {
		workers = 8
	}
	shown := make([]string, len(targets))
	for i, s := range targets {
		shown[i] = redactTarget(s)
	}
	res := scan.NewResult(strings.Join(shown, ", "), o)
	if len(targets) > 3 {
		res.Source = fmt.Sprintf("%d network endpoints", len(targets))
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, workers)
	for _, s := range targets {
		res.Summary.Objects++
		wg.Add(1)
		sem <- struct{}{}
		go func(s string) {
			defer wg.Done()
			defer func() { <-sem }()
			t, err := ParseTarget(s)
			var f *scan.Finding
			if err == nil {
				f, err = Probe(ctx, t, o)
			}
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				res.AddError(redactTarget(s) + ": " + redactErr(s, err))
				return
			}
			res.Add(*f, algo.RiskNone)
		}(s)
	}
	wg.Wait()
	res.Finish()
	return res
}

// ---------------------------------------------------------------- TLS

var pqGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}

func isPQ(c tls.CurveID) bool {
	for _, g := range pqGroups {
		if c == g {
			return true
		}
	}
	return false
}

func groupName(c tls.CurveID) string {
	switch c {
	case tls.CurveP256:
		return "ECDH-P256"
	case tls.CurveP384:
		return "ECDH-P384"
	case tls.CurveP521:
		return "ECDH-P521"
	case tls.SecP256r1MLKEM768:
		return "SecP256r1MLKEM768"
	case tls.SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024"
	case 0:
		return ""
	}
	return c.String()
}

// symmetricOf turns "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" into "AES-128-GCM".
func symmetricOf(suite string) string {
	s := suite
	if _, after, ok := strings.Cut(s, "_WITH_"); ok {
		s = after
	} else {
		s = strings.TrimPrefix(s, "TLS_")
	}
	for _, h := range []string{"_SHA384", "_SHA256", "_SHA"} {
		s = strings.TrimSuffix(s, h)
	}
	return strings.NewReplacer("3DES_EDE_CBC", "3DES-CBC", "_", "-").Replace(s)
}

func versionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	}
	return fmt.Sprintf("0x%04x", v)
}

func handshake(ctx context.Context, t Target, cfg *tls.Config) (*tls.ConnectionState, error) {
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	raw, err := dial(ctx, t)
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(Timeout))
	if t.Proto != "" {
		if _, err := startTLS(raw, t.Proto); err != nil {
			return nil, err
		}
	}
	c := tls.Client(raw, cfg)
	if err := c.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	st := c.ConnectionState()
	return &st, nil
}

func baseConfig(t Target) *tls.Config {
	// Inventory, not trust: certificate verification is done and reported separately.
	cfg := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12} //rewrap:ignore go-tls-insecure see above
	cfg.ServerName = t.serverName()
	return cfg
}

func certKey(c *x509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA-%d signature", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA-" + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return c.PublicKeyAlgorithm.String() + " signature"
}

// legacyConfig offers every protocol version and cipher suite Go can speak,
// including insecure ones, to see what an old or misconfigured server
// accepts. Used only for inventory.
func legacyConfig(t Target, minV, maxV uint16) *tls.Config {
	cfg := baseConfig(t)
	cfg.MinVersion, cfg.MaxVersion = minV, maxV
	for _, cs := range tls.CipherSuites() {
		cfg.CipherSuites = append(cfg.CipherSuites, cs.ID)
	}
	for _, cs := range tls.InsecureCipherSuites() {
		cfg.CipherSuites = append(cfg.CipherSuites, cs.ID)
	}
	return cfg
}

// weakSuites lists the insecure suites a server accepts (up to 8 probes).
func weakSuites(ctx context.Context, t Target) ([]string, error) {
	var offer []uint16
	for _, cs := range tls.InsecureCipherSuites() {
		offer = append(offer, cs.ID)
	}
	var found []string
	for i := 0; i < 8 && len(offer) > 0; i++ {
		cfg := baseConfig(t)
		// Inventory only: offering old versions is how the probe finds servers
		// that still accept them; no data is protected with this config.
		cfg.MinVersion, cfg.MaxVersion, cfg.CipherSuites = tls.VersionTLS10, tls.VersionTLS12, offer //rewrap:ignore go-tls-old-version probe
		st, err := handshake(ctx, t, cfg)
		if err != nil {
			if inconclusive(err) {
				return found, err
			}
			break
		}
		found = append(found, tls.CipherSuiteName(st.CipherSuite))
		rest := offer[:0]
		for _, id := range offer {
			if id != st.CipherSuite {
				rest = append(rest, id)
			}
		}
		offer = rest
	}
	return found, nil
}

func probeTLS(ctx context.Context, t Target, o scan.Options) (*scan.Finding, error) {
	// The first handshake uses client defaults, which offer the hybrid
	// group first, like current browsers: what it negotiates is what real
	// clients get.
	st, err := handshake(ctx, t, baseConfig(t))
	if errors.Is(err, errNoTLS) {
		return noTLSFinding(t, dbInfo(ctx, t), o), nil
	}
	if err != nil && unreachable(err) {
		// Nothing listens (or the address is filtered): retrying with other
		// TLS settings cannot help, and would only multiply the wait.
		return nil, fmt.Errorf("tls handshake: %w", err)
	}
	// capped: the handshake that succeeded offered at most TLS 1.2, so the
	// version it got says nothing about TLS 1.3 support.
	capped := false
	if err != nil && t.Proto != "" {
		// A database server: no raw SSL 3.0 probe, and no retry with every
		// legacy suite unless TLS 1.2 failed for lack of a shared one.
		var lerr error
		if st, lerr = handshake(ctx, t, legacyConfig(t, tls.VersionTLS10, tls.VersionTLS12)); lerr != nil {
			return nil, fmt.Errorf("tls handshake: %w", err)
		}
		err, capped = nil, true
	}
	if err != nil {
		// An old server may share no modern suite or version with us: try
		// everything, so it is reported instead of looking unreachable.
		var lerr error
		if st, lerr = handshake(ctx, t, legacyConfig(t, tls.VersionTLS10, tls.VersionTLS12)); lerr != nil {
			// Two timeouts in a row: the server accepts connections but does
			// not speak; an SSL 3.0 probe would only wait a third time.
			if !inconclusive(lerr) {
				if suite, ok, _ := ssl3Reply(ctx, t); ok {
					return ssl3OnlyFinding(t, suite, o), nil
				}
			}
			return nil, fmt.Errorf("tls handshake: %w", err)
		}
		capped = true
	}
	f := &scan.Finding{Location: t.String(), Format: FormatTLS, Migrate: scan.MigrateManual, Labels: map[string]string{}}
	if t.addr != "" && t.addr != t.Host {
		f.Labels["address"] = t.addr
	}
	if t.SNI != "" {
		f.Labels["sni"] = t.SNI
	}
	if t.Proto != "" {
		f.Labels["protocol"] = t.Proto
		f.Labels["tls"] = "yes"
		if v := dbInfo(ctx, t); v != "" {
			f.Labels["server"] = v
		}
	}
	add := func(i algo.Info) { f.Algorithms = append(f.Algorithms, i) }
	var notes []string
	// incomplete lists the checks that could not finish (the server stopped
	// answering or timed out): their result is unknown, not "no".
	var incomplete []string
	notAssessed := func(check string, err error) {
		incomplete = append(incomplete, check)
		notes = append(notes, fmt.Sprintf("%s not assessed (%s)", strings.ReplaceAll(check, "_", " "), shortErr(err)))
	}

	f.Labels["version"] = versionName(st.Version)
	f.Labels["cipher"] = tls.CipherSuiteName(st.CipherSuite)
	add(algo.Classify(versionName(st.Version)))
	add(algo.Classify(symmetricOf(tls.CipherSuiteName(st.CipherSuite))))

	pq := isPQ(st.CurveID)
	supportedOnly := ""
	pqUnknown := false
	if !pq {
		pqCfg := baseConfig(t)
		pqCfg.MinVersion, pqCfg.CurvePreferences = tls.VersionTLS13, pqGroups
		pst, err := handshake(ctx, t, pqCfg)
		switch {
		case err == nil && isPQ(pst.CurveID):
			// Supported, but clients that also offer a classical group (all
			// browsers do) get the classical one: still at risk.
			supportedOnly = groupName(pst.CurveID)
			notes = append(notes, fmt.Sprintf("supports %s but chooses %s when clients also offer it", supportedOnly, groupName(st.CurveID)))
		case inconclusive(err):
			pqUnknown = true
			notAssessed("post_quantum_support", err)
		}
	}
	kex := groupName(st.CurveID)
	if kex == "" {
		kex = "RSA key transport"
		notes = append(notes, "RSA key exchange: no forward secrecy")
	}
	f.Labels["key_exchange"] = kex
	noTLS13 := st.Version < tls.VersionTLS13 && !capped
	if noTLS13 {
		f.Labels["tls13"] = "no"
	}
	switch {
	case pq:
		f.Labels["pq_key_exchange"] = "yes"
		add(algo.Classify(kex))
	case supportedOnly != "":
		f.Labels["pq_key_exchange"] = "supported, not preferred"
		k := algo.Classify(kex)
		k.Advice = fmt.Sprintf("The server supports %s but chooses %s when clients also offer it, so real clients get quantum-vulnerable key exchange. Configure the server to prefer the hybrid group (list it first, e.g. ssl_ecdh_curve X25519MLKEM768:X25519; see `rewrap remediate`).", supportedOnly, kex)
		add(k)
	case pqUnknown:
		// Real clients get the classical group (the first handshake offered
		// the hybrid one first); whether the server could do better is not
		// known.
		f.Labels["pq_key_exchange"] = "unknown"
		k := algo.Classify(kex)
		k.Advice = fmt.Sprintf("Clients get %s, which is quantum-vulnerable: recorded traffic can be decrypted later. Rewrap could not finish checking whether the server supports post-quantum key exchange at all (the server stopped answering): scan it again. To fix, enable the hybrid group X25519MLKEM768 and list it first; `rewrap remediate` shows how.", kex)
		add(k)
	default:
		f.Labels["pq_key_exchange"] = "no"
		k := algo.Classify(kex)
		k.Advice = "Key exchange is quantum-vulnerable: recorded traffic can be decrypted later. Enable the hybrid group X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, Go 1.24+). `rewrap remediate` shows the configuration for nginx, Apache, HAProxy, Caddy, Envoy, Go, ingress-nginx and AWS load balancers; `rewrap pqcheck` tests that the network path tolerates it first."
		if noTLS13 {
			k.Advice = "Key exchange is quantum-vulnerable: recorded traffic can be decrypted later. The server does not offer TLS 1.3, and post-quantum key exchange (X25519MLKEM768) needs TLS 1.3: enable TLS 1.3 first (OpenSSL 1.1.1+), then the hybrid group (OpenSSL 3.5+, BoringSSL, Go 1.24+). `rewrap remediate` shows the configuration; `rewrap pqcheck` tests that the network path tolerates it."
		}
		add(k)
	}

	f.Labels["legacy_versions"] = "no"
	legacyUnknown := false
	for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11} {
		_, err := handshake(ctx, t, legacyConfig(t, v, v)) // every suite: old servers rarely share modern ones
		switch {
		case err == nil:
			f.Labels["legacy_versions"] = "yes"
			add(algo.Classify(versionName(v)))
			notes = append(notes, versionName(v)+" still accepted")
		case inconclusive(err):
			if !legacyUnknown {
				notAssessed("legacy_versions", err)
			}
			legacyUnknown = true
		}
	}
	if t.Proto == "" {
		_, ok, err := ssl3Reply(ctx, t)
		switch {
		case ok:
			f.Labels["legacy_versions"] = "yes"
			add(algo.Classify("SSL 3.0"))
			notes = append(notes, "SSL 3.0 still accepted (POODLE, RFC 7568)")
		case inconclusive(err):
			if !legacyUnknown {
				notAssessed("legacy_versions", err)
			}
			legacyUnknown = true
		}
	}
	if legacyUnknown && f.Labels["legacy_versions"] == "no" {
		f.Labels["legacy_versions"] = "unknown"
	}

	weak, werr := weakSuites(ctx, t)
	if len(weak) > 0 {
		f.Labels["weak_suites"] = strings.Join(weak, ",")
		for _, w := range weak {
			add(algo.Classify(symmetricOf(w)))
			if strings.HasPrefix(w, "TLS_RSA_") {
				a := algo.Classify("RSA")
				a.Advice = "RSA key transport: no forward secrecy, and quantum-vulnerable. Disable TLS_RSA_* cipher suites."
				add(a)
			}
		}
		notes = append(notes, "accepts insecure cipher suites: "+strings.Join(weak, ", "))
	}
	if inconclusive(werr) {
		notAssessed("weak_suites", werr)
	}
	if len(incomplete) > 0 {
		f.Labels["not_assessed"] = strings.Join(incomplete, ",")
	}

	if len(st.PeerCertificates) > 0 {
		leaf := st.PeerCertificates[0]
		add(algo.Classify(certKey(leaf)))
		if strings.Contains(leaf.SignatureAlgorithm.String(), "SHA1") {
			add(algo.Classify("SHA-1"))
		}
		f.Labels["subject"] = leaf.Subject.String()
		f.Labels["issuer"] = leaf.Issuer.String()
		f.Labels["not_after"] = leaf.NotAfter.UTC().Format(time.RFC3339)
		opts := x509.VerifyOptions{Intermediates: x509.NewCertPool()}
		if t.Proto != "" {
			opts.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
		}
		opts.DNSName = t.serverName()
		// The certificates the server sends after its own (intermediate
		// CAs) are part of what a client must trust: their keys and
		// signatures are listed too.
		var chain []string
		have := map[string]bool{}
		for _, a := range f.Algorithms {
			have[a.Name] = true
		}
		for _, c := range st.PeerCertificates[1:] {
			opts.Intermediates.AddCert(c)
			k := certKey(c)
			chain = append(chain, k)
			if !have[k] {
				have[k] = true
				add(algo.Classify(k))
			}
			if strings.Contains(c.SignatureAlgorithm.String(), "SHA1") && !have["SHA-1"] && !selfSigned(c) {
				have["SHA-1"] = true
				add(algo.Classify("SHA-1"))
			}
		}
		if len(chain) > 0 {
			f.Labels["chain_keys"] = strings.Join(chain, ",")
		}
		if _, err := leaf.Verify(opts); err != nil {
			f.Labels["verified"] = "no"
			notes = append(notes, "certificate not trusted: "+shortErr(err))
		} else {
			f.Labels["verified"] = "yes"
		}
		if time.Now().After(leaf.NotAfter) {
			f.Labels["expired"] = "yes"
			notes = append(notes, "certificate expired")
		}
	}
	f.Detail = fmt.Sprintf("%s, %s, key exchange %s", f.Labels["version"], f.Labels["cipher"], f.Labels["key_exchange"])
	if len(notes) > 0 {
		f.Detail += "; " + strings.Join(notes, "; ")
	}
	return f.Finalize(o), nil
}

// selfSigned reports whether a certificate signs itself (a root sent along
// with the chain): its own signature is not checked by clients.
func selfSigned(c *x509.Certificate) bool {
	return bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignatureFrom(c) == nil
}

func shortErr(err error) string {
	s := err.Error()
	if len(s) > 120 {
		s = s[:120] + "…"
	}
	return s
}

// ---------------------------------------------------------------- SSH

var sshKex = map[string]algo.Info{
	"mlkem768x25519-sha256": algo.Classify("ML-KEM-768+X25519"),
	// draft-ietf-sshm-mlkem-hybrid-kex (QA SCAN-17).
	"mlkem768nistp256-sha256":            algo.Classify("ML-KEM-768+P256"),
	"mlkem1024nistp384-sha384":           algo.Classify("ML-KEM-1024+P384"),
	"sntrup761x25519-sha512":             algo.Classify("sntrup761+X25519"),
	"sntrup761x25519-sha512@openssh.com": algo.Classify("sntrup761+X25519"),
	"curve25519-sha256":                  algo.Classify("X25519"),
	"curve25519-sha256@libssh.org":       algo.Classify("X25519"),
	"ecdh-sha2-nistp256":                 algo.Classify("ECDH-P256"),
	"ecdh-sha2-nistp384":                 algo.Classify("ECDH-P384"),
	"ecdh-sha2-nistp521":                 algo.Classify("ECDH-P521"),
	"diffie-hellman-group14-sha256":      algo.Classify("Diffie-Hellman"),
	"diffie-hellman-group16-sha512":      algo.Classify("Diffie-Hellman"),
	"diffie-hellman-group18-sha512":      algo.Classify("Diffie-Hellman"),
}

// weakSSH lists algorithms that are broken or deprecated today.
var weakSSH = map[string]algo.Info{
	"diffie-hellman-group1-sha1":         {Name: "DH group1 (1024-bit) with SHA-1", Kind: algo.Asymmetric, QuantumVulnerable: true, Risk: algo.RiskCritical, Advice: "Disable diffie-hellman-group1-sha1: 1024-bit DH is within reach of well-funded attackers."},
	"diffie-hellman-group14-sha1":        {Name: "DH group14 with SHA-1", Kind: algo.Asymmetric, QuantumVulnerable: true, Risk: algo.RiskHigh, Advice: "Disable SHA-1 key exchange."},
	"diffie-hellman-group-exchange-sha1": {Name: "DH group exchange with SHA-1", Kind: algo.Asymmetric, QuantumVulnerable: true, Risk: algo.RiskHigh, Advice: "Disable diffie-hellman-group-exchange-sha1: SHA-1 key exchange (RFC 9142)."},
	"ssh-rsa":                            {Name: "RSA with SHA-1 signature", Kind: algo.Signature, QuantumVulnerable: true, Risk: algo.RiskHigh, Advice: "Disable ssh-rsa (SHA-1) host key signatures; use rsa-sha2-512 or Ed25519."},
	"ssh-dss":                            algo.Classify("DSA"),
	"3des-cbc":                           algo.Classify("3DES"),
	"arcfour":                            algo.Classify("RC4"),
	"arcfour128":                         algo.Classify("RC4"),
	"arcfour256":                         algo.Classify("RC4"),
	"aes128-cbc":                         algo.Classify("AES-128-CBC"),
	"aes256-cbc":                         algo.Classify("AES-256-CBC"),
	"aes192-cbc":                         algo.Classify("AES-192-CBC"),
	"blowfish-cbc":                       algo.Classify("Blowfish"),
	"cast128-cbc":                        algo.Classify("CAST128"),
	"hmac-md5":                           {Name: "hmac-md5", Kind: algo.Hash, Risk: algo.RiskHigh, Advice: "Disable MD5-based MACs; use hmac-sha2-256-etm@openssh.com."},
	"hmac-md5-96":                        {Name: "hmac-md5-96", Kind: algo.Hash, Risk: algo.RiskHigh, Advice: "Disable MD5-based MACs; use hmac-sha2-256-etm@openssh.com."},
	"hmac-sha1":                          {Name: "hmac-sha1", Kind: algo.Hash, Risk: algo.RiskMedium, Advice: "Prefer hmac-sha2-256-etm@openssh.com over SHA-1 MACs."},
	"hmac-sha1-96":                       {Name: "hmac-sha1-96", Kind: algo.Hash, Risk: algo.RiskMedium, Advice: "Prefer hmac-sha2-256-etm@openssh.com over SHA-1 MACs."},
	"umac-64@openssh.com":                {Name: "umac-64", Kind: algo.Hash, Risk: algo.RiskMedium, Advice: "64-bit MAC tags are short: prefer umac-128-etm or hmac-sha2-256-etm."},
	"hmac-ripemd160":                     {Name: "hmac-ripemd160", Kind: algo.Hash, Risk: algo.RiskMedium, Advice: "Prefer hmac-sha2-256-etm@openssh.com."},
}

var sshHostKeys = map[string]string{
	"ssh-ed25519": "Ed25519", "rsa-sha2-512": "RSA signature", "rsa-sha2-256": "RSA signature",
	"ecdsa-sha2-nistp256": "ECDSA-P256", "ecdsa-sha2-nistp384": "ECDSA-P384", "ecdsa-sha2-nistp521": "ECDSA-P521",
}

func probeSSH(ctx context.Context, t Target, o scan.Options) (*scan.Finding, error) {
	conn, err := dial(ctx, t)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(Timeout))
	if _, err := io.WriteString(conn, "SSH-2.0-rewrap_probe\r\n"); err != nil {
		return nil, err
	}
	br := bufio.NewReader(conn)
	banner, err := readSSHBanner(br)
	if err != nil {
		return nil, err
	}
	lists, err := readKexInit(br)
	if err != nil {
		return nil, err
	}
	f := &scan.Finding{Location: t.String(), Format: FormatSSH, Migrate: scan.MigrateManual, Labels: map[string]string{"banner": banner}}
	// One connection: record the address it reached.
	if a, ok := conn.RemoteAddr().(*net.TCPAddr); ok && a.IP.String() != t.Host {
		f.Labels["address"] = a.IP.String()
	}
	var notes []string
	kexes, hostKeys, ciphers := lists[0], lists[1], lists[2]
	var macs []string
	if len(lists) > 4 {
		macs = lists[4]
		f.Labels["macs"] = strings.Join(macs, ",")
	}
	f.Labels["kex"] = strings.Join(kexes, ",")
	pq := false
	var best *algo.Info
	for _, k := range kexes {
		if i, ok := sshKex[k]; ok && !i.QuantumVulnerable { // every non-vulnerable entry is a PQ hybrid
			pq = true
			best = &i
			break
		}
	}
	const kexAdvice = "Key exchange is quantum-vulnerable: recorded sessions can be decrypted later. Enable mlkem768x25519-sha256 (OpenSSH 9.9+) or sntrup761x25519-sha512 (OpenSSH 9.0+)."
	if !pq {
		for _, k := range kexes {
			if i, ok := sshKex[k]; ok {
				i.Advice = kexAdvice
				best = &i
				break
			}
		}
	}
	if best == nil {
		// Not in our table (for example diffie-hellman-group-exchange-*):
		// every SSH key exchange that is not a post-quantum hybrid is
		// classical Diffie-Hellman or ECDH.
		for _, k := range kexes {
			if strings.HasPrefix(k, "ext-info") || strings.HasPrefix(k, "kex-strict") {
				continue
			}
			best = &algo.Info{Name: "SSH key exchange " + k, Kind: algo.Asymmetric, QuantumVulnerable: true, Risk: algo.RiskHigh, Advice: kexAdvice}
			break
		}
	}
	if best != nil {
		f.Algorithms = append(f.Algorithms, *best)
	}
	f.Labels["pq_key_exchange"] = map[bool]string{true: "yes", false: "no"}[pq]
	seen := map[string]bool{}
	for _, hk := range hostKeys {
		if i, ok := sshHostKeyInfo(hk); ok && !seen[i.Name] {
			seen[i.Name] = true
			f.Algorithms = append(f.Algorithms, i)
		}
	}
	if len(hostKeys) > 0 {
		f.Labels["host_keys"] = printable(strings.Join(hostKeys, ","), 1024)
	}
	var weak []string
	for _, a := range append(append(append(append([]string{}, kexes...), hostKeys...), ciphers...), macs...) {
		if i, ok := weakSSH[a]; ok {
			f.Algorithms = append(f.Algorithms, i)
			weak = append(weak, a)
		}
	}
	sort.Strings(weak)
	if len(weak) > 0 {
		notes = append(notes, "weak algorithms offered: "+strings.Join(weak, ", "))
	}
	f.Detail = fmt.Sprintf("%s; post-quantum key exchange: %s", banner, f.Labels["pq_key_exchange"])
	if len(notes) > 0 {
		f.Detail += "; " + strings.Join(notes, "; ")
	}
	return f.Finalize(o), nil
}

// readKexInit reads the server's first binary packet (SSH_MSG_KEXINIT) and
// returns its name-lists: kex, host key, ciphers c2s, ciphers s2c, ...
func readKexInit(r io.Reader) ([][]string, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, fmt.Errorf("ssh kexinit: %w", err)
	}
	length := binary.BigEndian.Uint32(hdr[:4])
	if length < 2 || length > 256*1024 {
		return nil, errors.New("ssh kexinit: bad packet length")
	}
	body := make([]byte, length-1)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, fmt.Errorf("ssh kexinit: %w", err)
	}
	pad := int(hdr[4])
	if pad > len(body) {
		return nil, errors.New("ssh kexinit: bad padding")
	}
	p := body[:len(body)-pad]
	if len(p) < 17 || p[0] != 20 {
		return nil, errors.New("ssh kexinit: unexpected message")
	}
	p = p[17:] // message type + 16-byte cookie
	var lists [][]string
	for i := 0; i < 10 && len(p) >= 4; i++ {
		n := binary.BigEndian.Uint32(p)
		if int(n) > len(p)-4 {
			return nil, errors.New("ssh kexinit: truncated name-list")
		}
		var l []string
		if n > 0 {
			l = strings.Split(string(p[4:4+n]), ",")
			for j, name := range l {
				l[j] = printable(name, 128) // names go into reports
			}
		}
		lists = append(lists, l)
		p = p[4+n:]
	}
	if len(lists) < 3 {
		return nil, errors.New("ssh kexinit: too few name-lists")
	}
	return lists, nil
}
