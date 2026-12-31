package netscan

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

func trafficFindings(t *testing.T, paths ...string) (map[string]scan.Finding, *scan.Result) {
	t.Helper()
	res, err := ImportLogs(paths, scan.Options{SecrecyYears: 10})
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]scan.Finding{}
	for _, f := range res.Findings {
		if _, dup := m[f.Location]; dup {
			t.Errorf("two findings for %s", f.Location)
		}
		m[f.Location] = f
	}
	return m, res
}

func hasAlg(f scan.Finding, name string) bool {
	for _, a := range f.Algorithms {
		if strings.EqualFold(a.Name, name) {
			return true
		}
	}
	return false
}

// The fixture folder must produce exactly these findings, no more.
func TestTrafficLogsExact(t *testing.T) {
	m, res := trafficFindings(t, "testdata/traffic")
	type want struct {
		format, pq, conns string
		vulnerable        bool
		risk              algo.Risk // minimum
		algs              []string
		labels            map[string]string
	}
	wants := map[string]want{
		// Zeek ssl.log + x509.log
		"tls://pq.example.com:443": {FormatTLSObserved, "yes", "3", true, algo.RiskNone, // the ECDSA certificate
			[]string{"X25519MLKEM768", "TLS 1.3", "AES-128-GCM", "ECDSA-P256"},
			map[string]string{"pq_connections": "2 of 2", "observed_clients": "2", "subject": "CN=pq.example.com", "observed_by": "Zeek ssl.log", "first_seen": "2025-12-01T00:00:00Z"}},
		"tls://mixed.example.com:443": {FormatTLSObserved, "partial", "2", true, algo.RiskHigh,
			[]string{"X25519", "X25519MLKEM768"},
			map[string]string{"pq_connections": "1 of 2", "classical_clients": "10.0.0.5"}},
		"tls://legacy.example.com:8443": {FormatTLSObserved, "no", "2", true, algo.RiskHigh,
			[]string{"RSA", "ECDH-P256", "TLS 1.0", "TLS 1.2", "AES-128-CBC", "RSA-2048 signature"},
			map[string]string{"pq_connections": "0 of 2", "versions": "TLS 1.0 (1), TLS 1.2 (1)"}},
		"tls://192.0.2.40:443": {FormatTLSObserved, "no", "1", true, algo.RiskHigh,
			[]string{"ECDH-P384", "AES-256-GCM"}, nil},
		"tls://broken.example.com:443": {FormatTLSObserved, "unknown", "0", false, algo.RiskNone, nil,
			map[string]string{"failed_handshakes": "1"}},
		// Zeek ssh.log
		"ssh://192.0.2.60:22": {FormatSSHObserved, "no", "1", true, algo.RiskHigh, []string{"X25519", "Ed25519"},
			map[string]string{"banner": "SSH-2.0-OpenSSH_8.9 (1)"}},
		"ssh://192.0.2.61:22": {FormatSSHObserved, "yes", "1", true, algo.RiskNone, []string{"Ed25519"}, nil}, // host key is a classical signature
		"ssh://192.0.2.62:22": {FormatSSHObserved, "no", "1", true, algo.RiskHigh,
			[]string{"DH group14 with SHA-1", "RSA with SHA-1 signature", "AES-128-CBC", "hmac-sha1"}, nil},
		// Zeek JSON
		"tls://json.example.com:443": {FormatTLSObserved, "partial", "2", true, algo.RiskHigh, []string{"AES-128-GCM"},
			map[string]string{"pq_connections": "1 of 2"}},
		// Firewall CSV, PAN-OS column names
		"tls://fw.example.com:443": {FormatTLSObserved, "partial", "2", true, algo.RiskHigh,
			[]string{"ECDH-P256", "AES-256-GCM", "AES-128-GCM"},
			map[string]string{"observed_by": "firewall log", "first_seen": "2026-12-01T10:00:00Z", "last_seen": "2026-12-01T10:00:05Z"}},
		"tls://old.example.com:443": {FormatTLSObserved, "no", "1", true, algo.RiskHigh, []string{"RSA", "TLS 1.0", "AES-128-CBC"}, nil},
		"tls://strict.example.com:443": {FormatTLSObserved, "unknown", "0", false, algo.RiskNone, nil,
			map[string]string{"failed_handshakes": "1"}},
		// Firewall CSV, syslog field names
		"tls://siem.example.com:8443": {FormatTLSObserved, "no", "1", true, algo.RiskHigh, []string{"X25519", "TLS 1.3"}, nil},
	}
	for loc, w := range wants {
		f, ok := m[loc]
		if !ok {
			t.Errorf("missing %s", loc)
			continue
		}
		if f.Format != w.format || f.Labels["pq_key_exchange"] != w.pq || f.Labels["observed_connections"] != w.conns {
			t.Errorf("%s: format %q pq %q conns %q, want %q %q %q", loc, f.Format, f.Labels["pq_key_exchange"], f.Labels["observed_connections"], w.format, w.pq, w.conns)
		}
		if f.QuantumVulnerable != w.vulnerable {
			t.Errorf("%s: quantum vulnerable %v, want %v (%+v)", loc, f.QuantumVulnerable, w.vulnerable, f.Algorithms)
		}
		if f.Risk < w.risk {
			t.Errorf("%s: risk %v, want at least %v", loc, f.Risk, w.risk)
		}
		for _, a := range w.algs {
			if !hasAlg(f, a) {
				t.Errorf("%s: no %s in %+v", loc, a, f.Algorithms)
			}
		}
		for k, v := range w.labels {
			if f.Labels[k] != v {
				t.Errorf("%s: label %s = %q, want %q", loc, k, f.Labels[k], v)
			}
		}
	}
	for loc := range m {
		if _, ok := wants[loc]; !ok {
			t.Errorf("unexpected finding %s: %+v", loc, m[loc])
		}
	}
	if res.Summary.Errors != 0 {
		t.Errorf("errors: %v", res.ErrorList)
	}
	// The partial endpoint's advice points at the clients, not the server.
	for _, a := range m["tls://mixed.example.com:443"].Algorithms {
		if a.Name == "X25519" && !strings.Contains(a.Advice, "did not offer") {
			t.Errorf("mixed advice: %s", a.Advice)
		}
	}
	if d := m["tls://legacy.example.com:8443"].Detail; !strings.Contains(d, "observed 2 connections from 1 clients") {
		t.Errorf("detail: %s", d)
	}
}

func TestTrafficGzipAndErrors(t *testing.T) {
	dir := t.TempDir()
	b, _ := os.ReadFile("testdata/traffic/ssl.log")
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write(b)
	zw.Close()
	gz := filepath.Join(dir, "ssl.00:00:00-01:00:00.log.gz")
	os.WriteFile(gz, buf.Bytes(), 0o600)
	m, _ := trafficFindings(t, gz)
	if m["tls://pq.example.com:443"].Labels["pq_key_exchange"] != "yes" {
		t.Errorf("gzip: %+v", m)
	}

	bad := filepath.Join(dir, "other.csv")
	os.WriteFile(bad, []byte("name,size\na,1\n"), 0o600)
	if _, err := ImportLogs([]string{bad}, scan.Options{}); err == nil || !strings.Contains(err.Error(), "not a recognized log") {
		t.Errorf("unrecognized CSV: %v", err)
	}
	empty := filepath.Join(dir, "empty")
	os.Mkdir(empty, 0o700)
	if _, err := ImportLogs([]string{empty}, scan.Options{}); err == nil || !strings.Contains(err.Error(), "no ssl, ssh") {
		t.Errorf("empty folder: %v", err)
	}
	// Only failures logged (a firewall's default): say what to change.
	fail := filepath.Join(dir, "fails.csv")
	os.WriteFile(fail, []byte("Destination address,TLS Version,Error\n203.0.113.9,,handshake failure\n"), 0o600)
	res, err := ImportLogs([]string{fail}, scan.Options{})
	if err != nil || len(res.Findings) != 1 || res.Findings[0].Labels["failed_handshakes"] != "1" {
		t.Errorf("failures only: %v %+v", err, res)
	}
	// One unreadable log among good ones is reported, not fatal.
	res, err = ImportLogs([]string{"testdata/traffic/ssh.log", bad}, scan.Options{})
	if err != nil || res.Summary.Errors != 1 || len(res.Findings) != 3 {
		t.Errorf("partial: %v %+v", err, res.Summary)
	}
}

func TestGroupNames(t *testing.T) {
	for in, want := range map[string]string{
		"X25519MLKEM768": "X25519MLKEM768", "x25519_mlkem768": "X25519MLKEM768", "unknown-4588": "X25519MLKEM768",
		"secp256r1": "ECDH-P256", "prime256v1": "ECDH-P256", "P-384": "ECDH-P384", "x25519": "X25519",
		"ffdhe2048": "Diffie-Hellman", "SecP256r1MLKEM768": "SecP256r1MLKEM768", "": "",
	} {
		if got := groupFromName(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	for _, g := range []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "ML-KEM-768"} {
		if !postQuantum(g) {
			t.Errorf("%s should be post-quantum", g)
		}
	}
	for _, g := range []string{"X25519", "ECDH-P256", "Diffie-Hellman"} {
		if postQuantum(g) {
			t.Errorf("%s should not be post-quantum", g)
		}
	}
	for in, want := range map[string]string{"TLSv13": "TLS 1.3", "TLS1.2": "TLS 1.2", "TLSv1.0": "TLS 1.0", "SSLv3": "SSL 3.0"} {
		if got := tlsVersion(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

// QA SCAN-17: a malformed JSON line does not end the file, a resumed-only
// endpoint is not a clean result, and the SSH ML-KEM/NIST hybrid is
// post-quantum.
func TestTrafficQAFindings(t *testing.T) {
	dir := t.TempDir()
	ssl := `{"_path":"ssl","ts":1765000000,"id.orig_h":"10.0.0.1","id.resp_h":"203.0.113.1","id.resp_p":443,"server_name":"json.example","version":"TLSv13","cipher":"TLS_AES_256_GCM_SHA384","curve":"X25519MLKEM768","established":true}
{"_path":"ssl", not json
{"_path":"ssl","ts":1765000001,"id.orig_h":"10.0.0.2","id.resp_h":"203.0.113.1","id.resp_p":443,"server_name":"json.example","version":"TLSv13","cipher":"TLS_AES_256_GCM_SHA384","curve":"x25519","established":true}
{"_path":"ssl","ts":1765000002,"id.orig_h":"10.0.0.3","id.resp_h":"203.0.113.2","id.resp_p":443,"server_name":"resumed.example","version":"TLSv13","cipher":"TLS_AES_256_GCM_SHA384","resumed":true,"established":true}
{"_path":"ssh","ts":1765000003,"id.orig_h":"10.0.0.4","id.resp_h":"10.2.0.4","id.resp_p":22,"kex_alg":"mlkem768nistp256-sha256","host_key_alg":"ssh-ed25519","cipher_alg":"aes256-gcm@openssh.com"}
`
	p := filepath.Join(dir, "conn.json.log")
	os.WriteFile(p, []byte(ssl), 0o600)
	res, err := ImportLogs([]string{p}, scan.Options{SecrecyYears: 10})
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]scan.Finding{}
	for _, f := range res.Findings {
		m[f.Location] = f
	}
	if f := m["tls://json.example:443"]; f.Labels["pq_key_exchange"] != "partial" {
		t.Errorf("connection after the malformed line lost: %+v", f.Labels)
	}
	if res.Summary.Errors != 1 {
		t.Errorf("malformed line not reported: %d errors", res.Summary.Errors)
	}
	if f := m["tls://resumed.example:443"]; f.Risk < algo.RiskLow || f.Labels["pq_key_exchange"] != "unknown" {
		t.Errorf("resumed-only: %v %+v", f.Risk, f.Labels)
	}
	if f := m["ssh://10.2.0.4:22"]; f.Labels["pq_key_exchange"] != "yes" {
		t.Errorf("SSH ML-KEM/NIST hybrid: %+v", f.Labels)
	}
	if w, ok := weakSSH["diffie-hellman-group-exchange-sha1"]; !ok || w.Risk < algo.RiskHigh {
		t.Error("diffie-hellman-group-exchange-sha1 is not listed as weak")
	}
}

// Phase H1: the same planted traffic, written as a Zeek ssl.log, a
// firewall CSV, an nginx JSON access log and a key=value access log whose
// fields are named in a field file, gives the same per-endpoint counts.
func TestAccessLogsMatchZeekAndFirewall(t *testing.T) {
	type conn struct{ client, sni, port, version, group, cipher string }
	var conns []conn
	add := func(n int, c conn) {
		for i := 0; i < n; i++ {
			c.client = "10.0.0." + strconv.Itoa(len(conns)%7+1)
			conns = append(conns, c)
		}
	}
	add(3, conn{sni: "pq.example.com", port: "443", version: "TLSv1.3", group: "X25519MLKEM768", cipher: "TLS_AES_128_GCM_SHA256"})
	add(2, conn{sni: "mixed.example.com", port: "443", version: "TLSv1.3", group: "X25519MLKEM768", cipher: "TLS_AES_256_GCM_SHA384"})
	add(2, conn{sni: "mixed.example.com", port: "443", version: "TLSv1.3", group: "x25519", cipher: "TLS_AES_256_GCM_SHA384"})
	add(4, conn{sni: "legacy.example.com", port: "8443", version: "TLSv1.2", group: "secp256r1", cipher: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"})
	dir := t.TempDir()
	write := func(name, s string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	var zeek, fw, nginx, kv strings.Builder
	zeek.WriteString("#separator \\x09\n#path\tssl\n#fields\tts\tid.orig_h\tid.resp_h\tid.resp_p\tversion\tcipher\tcurve\tserver_name\testablished\n")
	fw.WriteString("Receive Time,Source address,Destination address,Destination Port,Server Name Indication,TLS Version,Elliptic Curve,Cipher Suite\n")
	for i, c := range conns {
		ts := 1767225600 + i
		fmt.Fprintf(&zeek, "%d\t%s\t192.0.2.10\t%s\t%s\t%s\t%s\t%s\tT\n", ts, c.client, c.port, strings.Replace(c.version, "v", "v", 1), c.cipher, c.group, c.sni)
		fmt.Fprintf(&fw, "%s,%s,192.0.2.10,%s,%s,%s,%s,%s\n", time.Unix(int64(ts), 0).UTC().Format("2006/01/02 15:04:05"), c.client, c.port, c.sni, c.version, c.group, c.cipher)
		fmt.Fprintf(&nginx, `{"time_iso8601":"%s","remote_addr":"%s","server_addr":"192.0.2.10","server_port":"%s","ssl_server_name":"%s","ssl_protocol":"%s","ssl_curve":"%s","ssl_cipher":"%s","ssl_session_reused":".","status":200}`+"\n",
			time.Unix(int64(ts), 0).UTC().Format(time.RFC3339), c.client, c.port, c.sni, c.version, c.group, c.cipher)
		fmt.Fprintf(&kv, `at=%d peer=%s vhost=%s listen=%s proto=%s grp=%s suite="%s"`+"\n", ts, c.client, c.sni, c.port, c.version, c.group, c.cipher)
	}
	counts := func(fields map[string][]string, path string) map[string]string {
		t.Helper()
		res, err := ImportLogsWith([]string{path}, scan.Options{SecrecyYears: 10}, fields)
		if err != nil {
			t.Fatalf("%s: %v", filepath.Base(path), err)
		}
		out := map[string]string{}
		for _, f := range res.Findings {
			out[f.Location] = f.Labels["pq_connections"] + " / clients " + f.Labels["observed_clients"]
		}
		return out
	}
	want := counts(nil, write("ssl.log", zeek.String()))
	if len(want) != 3 || want["tls://pq.example.com:443"] != "3 of 3 / clients 3" || want["tls://mixed.example.com:443"] != "2 of 4 / clients 4" || want["tls://legacy.example.com:8443"] != "0 of 4 / clients 4" {
		t.Fatalf("zeek baseline: %v", want)
	}
	fields := map[string][]string{"time": {"at"}, "client": {"peer"}, "sni": {"vhost"}, "port": {"listen"}, "version": {"proto"}, "group": {"grp"}, "cipher": {"suite"}}
	for name, got := range map[string]map[string]string{
		"firewall CSV":         counts(nil, write("decrypt.csv", fw.String())),
		"nginx JSON":           counts(nil, write("access.json", nginx.String())),
		"key=value with names": counts(fields, write("edge-access.log", kv.String())),
	} {
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s: %v\nwant %v", name, got, want)
		}
	}
	// A folder holding all four reads each once: every connection counted
	// four times, nothing skipped.
	res, err := ImportLogsWith([]string{dir}, scan.Options{SecrecyYears: 10}, fields)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.Location == "tls://pq.example.com:443" && f.Labels["pq_connections"] != "12 of 12" {
			t.Errorf("folder of four logs: %s", f.Labels["pq_connections"])
		}
	}
	// Without the field file the key=value log is refused with a hint.
	if _, err := ImportLogs([]string{filepath.Join(dir, "edge-access.log")}, scan.Options{}); err == nil || !strings.Contains(err.Error(), "--fields") {
		t.Errorf("unnamed key=value fields: %v", err)
	}
}

// Review HR-4: key=value access log lines longer than 512 bytes (a user
// agent) are still read as key=value, not refused as a CSV.
func TestLongKeyValueLines(t *testing.T) {
	ua := strings.Repeat("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 ", 12)
	var b strings.Builder
	for i := 0; i < 3; i++ {
		fmt.Fprintf(&b, `remote_addr=10.0.0.%d ssl_server_name=shop.example.com server_port=443 ssl_protocol=TLSv1.3 ssl_curve=X25519MLKEM768 http_user_agent="%s"`+"\n", i+1, ua)
	}
	if len(strings.SplitN(b.String(), "\n", 2)[0]) < 600 {
		t.Fatal("test line too short")
	}
	p := filepath.Join(t.TempDir(), "access.log")
	os.WriteFile(p, []byte(b.String()), 0o644)
	res, err := ImportLogs([]string{p}, scan.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if res.TrafficCoverage == nil || res.TrafficCoverage.Total.PQ != 3 {
		t.Fatalf("coverage: %+v", res.TrafficCoverage)
	}
}

// Review HR-5: nginx logs both server_name (the configured one, often "_")
// and ssl_server_name; the TLS name wins. Logstash's @version is not a
// TLS version, and @timestamp is a time.
func TestAccessLogFieldPrecedence(t *testing.T) {
	dir := t.TempDir()
	kv := `server_name=_ ssl_server_name=shop.example.com server_port=443 remote_addr=10.0.0.1 ssl_protocol=TLSv1.3 ssl_curve=X25519MLKEM768` + "\n"
	js := `{"@version":"1","@timestamp":"2026-12-30T10:00:00Z","server_name":"_","ssl_server_name":"shop.example.com","server_port":"443","remote_addr":"10.0.0.2","ssl_protocol":"TLSv1.3","ssl_curve":"x25519"}` + "\n"
	os.WriteFile(filepath.Join(dir, "a-access.log"), []byte(kv), 0o644)
	os.WriteFile(filepath.Join(dir, "b-access.json"), []byte(js), 0o644)
	res, err := ImportLogs([]string{dir}, scan.Options{})
	if err != nil {
		t.Fatal(err)
	}
	c := res.TrafficCoverage
	if len(c.Services) != 1 || c.Services[0].Location != "tls://shop.example.com:443" || c.Total.Unknown != 0 || c.Total.PQ != 1 || c.Total.Classical != 1 {
		t.Fatalf("services %+v total %+v", c.Services, c.Total)
	}
	if c.From.IsZero() || c.From.Year() != 2026 {
		t.Errorf("@timestamp not read: %v", c.From)
	}
}

// Review HR-10: an access log line is a request. With a connection number
// each connection's handshake counts once; without one, the report says
// its figures count requests.
func TestAccessLogConnections(t *testing.T) {
	dir := t.TempDir()
	line := func(conn, n int) string {
		return fmt.Sprintf("remote_addr=10.0.0.1 ssl_server_name=shop.example.com server_port=443 ssl_protocol=TLSv1.3 ssl_curve=X25519MLKEM768 connection=%d connection_requests=%d\n", conn, n)
	}
	os.WriteFile(filepath.Join(dir, "with-access.log"), []byte(line(7, 1)+line(7, 2)+line(7, 3)+line(8, 1)), 0o644)
	res, err := ImportLogs([]string{filepath.Join(dir, "with-access.log")}, scan.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if c := res.TrafficCoverage; c.Total.Connections != 2 || c.PerRequest != 0 {
		t.Fatalf("with connection numbers: %+v per request %d", c.Total, c.PerRequest)
	}
	// The connection ID alone is enough.
	only := strings.ReplaceAll(line(9, 1)+line(9, 2), " connection_requests=1", "")
	only = strings.ReplaceAll(only, " connection_requests=2", "")
	os.WriteFile(filepath.Join(dir, "id-access.log"), []byte(only), 0o644)
	res, _ = ImportLogs([]string{filepath.Join(dir, "id-access.log")}, scan.Options{})
	if c := res.TrafficCoverage; c.Total.Connections != 1 {
		t.Fatalf("connection ID only: %+v", c.Total)
	}
	plain := "remote_addr=10.0.0.1 ssl_server_name=shop.example.com server_port=443 ssl_protocol=TLSv1.3 ssl_curve=X25519MLKEM768\n"
	os.WriteFile(filepath.Join(dir, "plain-access.log"), []byte(plain+plain+plain), 0o644)
	res, _ = ImportLogs([]string{filepath.Join(dir, "plain-access.log")}, scan.Options{})
	c := res.TrafficCoverage
	if c.Total.Connections != 3 || c.PerRequest != 3 {
		t.Fatalf("without: %+v per request %d", c.Total, c.PerRequest)
	}
	var b strings.Builder
	WriteCoverage(&b, NewCoverageReport(c, nil), "text", 0)
	if !strings.Contains(b.String(), "3 of them are requests") {
		t.Errorf("report does not say it counts requests:\n%s", b.String())
	}
}
