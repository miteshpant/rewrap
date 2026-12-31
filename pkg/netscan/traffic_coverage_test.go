// SPDX-License-Identifier: FSL-1.1-ALv2

package netscan

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/pkg/scan"
)

// Phase H2: coverage counts on generated logs match the planted numbers
// exactly, per service, per client network and per day.
func TestTrafficCoveragePlanted(t *testing.T) {
	var b strings.Builder
	b.WriteString("#separator \\x09\n#path\tssl\n#fields\tts\tid.orig_h\tid.resp_h\tid.resp_p\tversion\tcipher\tcurve\tserver_name\testablished\tresumed\n")
	day1, day2 := 1767225600, 1767225600+86400 // 2026-01-01 and 2026-01-02 UTC
	row := func(ts int, client, sni, curve, established, resumed string) {
		fmt.Fprintf(&b, "%d\t%s\t192.0.2.10\t443\tTLSv13\tTLS_AES_128_GCM_SHA256\t%s\t%s\t%s\t%s\n", ts, client, curve, sni, established, resumed)
	}
	// pq.example.com: 3 post-quantum, from 10.0.0.0/24.
	for i := 0; i < 3; i++ {
		row(day1+i, fmt.Sprintf("10.0.0.%d", i+1), "pq.example.com", "X25519MLKEM768", "T", "F")
	}
	// mixed.example.com: 2 post-quantum (10.0.0.0/24), 2 classical from
	// 10.9.9.0/24 (which never offers ML-KEM), 1 resumed, 1 failed, 1 with
	// a group Rewrap does not know.
	row(day1+10, "10.0.0.4", "mixed.example.com", "X25519MLKEM768", "T", "F")
	row(day2+10, "10.0.0.5", "mixed.example.com", "X25519MLKEM768", "T", "F")
	row(day2+11, "10.9.9.1", "mixed.example.com", "x25519", "T", "F")
	row(day2+12, "10.9.9.2", "mixed.example.com", "secp256r1", "T", "F")
	row(day2+13, "10.0.0.6", "mixed.example.com", "X25519MLKEM768", "T", "T")
	row(day2+14, "10.9.9.3", "mixed.example.com", "", "F", "F")
	row(day2+15, "10.0.0.7", "mixed.example.com", "made-up-group", "T", "F")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ssl.log"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := ImportLogs([]string{dir}, scan.Options{SecrecyYears: 10})
	if err != nil {
		t.Fatal(err)
	}
	c := res.TrafficCoverage
	if c == nil {
		t.Fatal("no traffic_coverage in the result")
	}
	want := scan.CoverageCounts{Connections: 9, PQ: 5, Classical: 2, Unknown: 1, Resumed: 1, Failed: 1}
	if c.Total != want {
		t.Fatalf("total %+v, want %+v", c.Total, want)
	}
	if s, ok := c.Total.Share(); !ok || int(s+0.5) != 71 {
		t.Fatalf("share %.1f, want 71 (5 of 7 known)", s)
	}
	svc := map[string]scan.CoverageCounts{}
	for _, s := range c.Services {
		svc[s.Location] = s.CoverageCounts
	}
	if svc["tls://pq.example.com:443"] != (scan.CoverageCounts{Connections: 3, PQ: 3}) {
		t.Errorf("pq service %+v", svc["tls://pq.example.com:443"])
	}
	if svc["tls://mixed.example.com:443"] != (scan.CoverageCounts{Connections: 6, PQ: 2, Classical: 2, Unknown: 1, Resumed: 1, Failed: 1}) {
		t.Errorf("mixed service %+v", svc["tls://mixed.example.com:443"])
	}
	if c.Services[0].Location != "tls://mixed.example.com:443" {
		t.Errorf("worst service first: %s", c.Services[0].Location)
	}
	cl := map[string]scan.ClientCoverage{}
	for _, g := range c.Clients {
		cl[g.Group] = g
	}
	if g := cl["10.9.9.0/24"]; !g.NeverPQ || g.Classical != 2 || g.Failed != 1 {
		t.Errorf("10.9.9.0/24: %+v", g)
	}
	if g := cl["10.0.0.0/24"]; g.NeverPQ || g.PQ != 5 || g.Resumed != 1 || g.Unknown != 1 {
		t.Errorf("10.0.0.0/24: %+v", g)
	}
	if c.Clients[0].Group != "10.9.9.0/24" {
		t.Errorf("client never on post-quantum should come first: %s", c.Clients[0].Group)
	}
	for _, g := range c.Clients {
		if strings.Count(g.Group, ".") == 3 && !strings.Contains(g.Group, "/") {
			t.Errorf("a single client address kept: %s", g.Group)
		}
	}
	if len(c.Days) != 2 || c.Days[0].Date != "2026-01-01" || c.Days[0].PQ != 4 || c.Days[1].Date != "2026-01-02" || c.Days[1].PQ != 1 || c.Days[1].Failed != 1 {
		t.Errorf("days %+v", c.Days)
	}
	if c.From.Unix() != int64(day1) || c.To.Unix() != int64(day2+15) {
		t.Errorf("from %v to %v", c.From, c.To)
	}
}

func TestClientGroup(t *testing.T) {
	for in, want := range map[string]string{"10.1.2.3": "10.1.2.0/24", "2001:db8:1:2:3::4": "2001:db8:1:2::/64", "": "unknown", "laptop-7": "laptop-7",
		// Review HR-6: with a port, in brackets, or as a forwarded-for list.
		"10.1.2.3:51234": "10.1.2.0/24", "[2001:db8:1:2:3::4]:443": "2001:db8:1:2::/64", "[2001:db8:1:2::9]": "2001:db8:1:2::/64",
		// Review HR-24: the last forwarded-for entry (the proxy's own view),
		// names with a port, and IPv6 zones.
		"203.0.113.9, 10.1.2.3": "10.1.2.0/24", "10.9.9.9,10.1.2.3": "10.1.2.0/24",
		"laptop-7:5555": "laptop-7", "fe80::1%eth0": "fe80::/64"} {
		if got := clientGroup(in); got != want {
			t.Errorf("clientGroup(%q) = %q, want %q", in, got, want)
		}
	}
}

// Phase H3: the coverage report's text, JSON and CSV carry the same numbers
// as the model, the JSON reads back for --since, and CSV cells cannot run
// as spreadsheet formulas.
func TestCoverageReport(t *testing.T) {
	c := &scan.TrafficCoverage{
		Total: scan.CoverageCounts{Connections: 16, PQ: 12, Classical: 4},
		Services: []scan.ServiceCoverage{
			{Location: "tls://api.example.com:443", CoverageCounts: scan.CoverageCounts{Connections: 10, PQ: 6, Classical: 4}},
			{Location: "tls://shop.example.com:443", CoverageCounts: scan.CoverageCounts{Connections: 6, PQ: 6}},
		},
		Clients: []scan.ClientCoverage{
			{Group: "=cmd|' /C calc'!A0", CoverageCounts: scan.CoverageCounts{Connections: 4, Classical: 4}, NeverPQ: true},
			{Group: "10.0.0.0/24", CoverageCounts: scan.CoverageCounts{Connections: 12, PQ: 12}},
		},
		Days: []scan.DayCoverage{{Date: "2026-12-29", CoverageCounts: scan.CoverageCounts{Connections: 10, PQ: 6, Classical: 4}}, {Date: "2026-12-30", CoverageCounts: scan.CoverageCounts{Connections: 6, PQ: 6}}},
	}
	prev := &scan.TrafficCoverage{Total: scan.CoverageCounts{Connections: 10, PQ: 6, Classical: 4}}
	r := NewCoverageReport(c, prev)
	var text, js, csvOut strings.Builder
	if err := WriteCoverage(&text, r, "text", 1); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"75% of connections (12 of 16", "+15 points (60% then)", "60%    6", "tls://api.example.com:443", "… and 1 more", "never used a post-quantum", "2026-12-30  100%"} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("text lacks %q:\n%s", want, text.String())
		}
	}
	if strings.Contains(text.String(), "shop.example.com") {
		t.Error("--top 1 listed a second service")
	}
	if err := WriteCoverage(&js, r, "json", 0); err != nil {
		t.Fatal(err)
	}
	back, err := ReadCoverage(strings.NewReader(js.String()))
	if err != nil || back.Total != c.Total || len(back.Services) != 2 {
		t.Fatalf("JSON does not read back: %v %+v", err, back)
	}
	if !strings.Contains(js.String(), `"change_points": 15`) || !strings.Contains(js.String(), `"share": 75`) {
		t.Errorf("JSON lacks share or change:\n%s", js.String())
	}
	if err := WriteCoverage(&csvOut, r, "csv", 0); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(csvOut.String(), "total,all,75,16,12,4,0,0,0,") || !strings.Contains(csvOut.String(), "client_network,'=cmd") {
		t.Errorf("CSV:\n%s", csvOut.String())
	}
	// A report with no known key exchange says so, not 0%.
	var none strings.Builder
	WriteCoverage(&none, NewCoverageReport(&scan.TrafficCoverage{Total: scan.CoverageCounts{Connections: 3, Unknown: 3}}, nil), "text", 10)
	if !strings.Contains(none.String(), "not known") || strings.Contains(none.String(), "0%") {
		t.Errorf("unknown share: %s", none.String())
	}
	// The full scan report (rewrap traffic --format json) reads too.
	full := `{"tool":"rewrap","findings":[],"traffic_coverage":{"total":{"connections":4,"post_quantum":1,"classical":3}}}`
	if got, err := ReadCoverage(strings.NewReader(full)); err != nil || got.Total.PQ != 1 {
		t.Errorf("full report: %v %+v", err, got)
	}
	if _, err := ReadCoverage(strings.NewReader(`{"tool":"rewrap","findings":[]}`)); err == nil {
		t.Error("a report without coverage was accepted")
	}
}

// Phase H4: in a lab, clients in one network reach a post-quantum server
// directly; clients in another go through a middlebox that drops a first
// flight over 1,200 bytes (a Go client's ClientHello with X25519MLKEM768 is
// about 1,300 bytes, a classical one about 250), so their post-quantum
// handshakes fail and only classical ones work. A log written from the real outcomes flags that
// network's path (and not the direct one), and pqcheck through the
// middlebox confirms it as broken.
func TestSuspectPathFromRealHandshakes(t *testing.T) {
	srv := tlsServer(t, nil)
	addr := strings.TrimPrefix(srv, "tls://")
	mb := brokenMiddlebox(t, addr, 1200)
	dial := func(to string, curves []tls.CurveID) (group string, ok bool) {
		d := &net.Dialer{Timeout: 3 * time.Second}
		c, err := tls.DialWithDialer(d, "tcp", to, &tls.Config{InsecureSkipVerify: true, ServerName: "app.example.com", CurvePreferences: curves, MinVersion: tls.VersionTLS13})
		if err != nil {
			return "", false
		}
		defer c.Close()
		return c.ConnectionState().CurveID.String(), true
	}
	var b strings.Builder
	b.WriteString("#separator \\x09\n#path\tssl\n#fields\tts\tid.orig_h\tid.resp_h\tid.resp_p\tversion\tcurve\tserver_name\testablished\n")
	ts := 1767225600
	logConn := func(client string, group string, ok bool) {
		ts++
		est := "T"
		if !ok {
			est, group = "F", ""
		}
		fmt.Fprintf(&b, "%d\t%s\t192.0.2.10\t443\tTLSv13\t%s\tapp.example.com\t%s\n", ts, client, group, est)
	}
	pq := []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	for i := 1; i <= 4; i++ { // the office: direct
		g, ok := dial(addr, pq)
		if !ok || g != "X25519MLKEM768" {
			t.Fatalf("direct post-quantum handshake: %q %v", g, ok)
		}
		logConn(fmt.Sprintf("10.10.0.%d", i), g, ok)
	}
	for i := 1; i <= 3; i++ { // the branch: through the middlebox, then a classical retry
		g, ok := dial(mb, pq)
		if ok {
			t.Fatalf("the middlebox let a post-quantum handshake through (%s)", g)
		}
		logConn(fmt.Sprintf("10.20.0.%d", i), g, ok)
		g, ok = dial(mb, []tls.CurveID{tls.X25519})
		if !ok {
			t.Fatal("classical handshake through the middlebox failed")
		}
		logConn(fmt.Sprintf("10.20.0.%d", i), g, ok)
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "ssl.log"), []byte(b.String()), 0o600)
	res, err := ImportLogs([]string{dir}, scan.Options{SecrecyYears: 10})
	if err != nil {
		t.Fatal(err)
	}
	sp := res.TrafficCoverage.SuspectPaths
	if len(sp) != 1 || sp[0].Client != "10.20.0.0/24" || sp[0].Service != "tls://app.example.com:443" || sp[0].Confidence != "high" ||
		sp[0].Failed != 3 || sp[0].Classical != 3 || sp[0].ServicePQ != 4 || sp[0].Check != "rewrap pqcheck tls://app.example.com:443" {
		t.Fatalf("suspect paths: %+v", sp)
	}
	var f scan.Finding
	for _, x := range res.Findings {
		if x.Location == "tls://app.example.com:443" {
			f = x
		}
	}
	if !strings.Contains(f.Labels["suspect_paths"], "10.20.0.0/24 (3 failed, classical works)") || !strings.Contains(f.Advice, "rewrap pqcheck") {
		t.Errorf("finding: %v / %s", f.Labels, f.Advice)
	}
	var text strings.Builder
	WriteCoverage(&text, NewCoverageReport(res.TrafficCoverage, nil), "text", 10)
	if !strings.Contains(text.String(), "Paths that may drop the post-quantum handshake") || !strings.Contains(text.String(), "high        10.20.0.0/24") {
		t.Errorf("report:\n%s", text.String())
	}
	// pqcheck, run "from the branch" (through the middlebox), confirms it;
	// from the office (direct) the path is fine.
	if r := Compat(context.Background(), target(t, "tls://"+mb)); r.Verdict != CompatBroken {
		t.Errorf("pqcheck through the middlebox: %s", r.Verdict)
	}
	if r := Compat(context.Background(), target(t, srv)); r.Verdict != CompatOK {
		t.Errorf("pqcheck direct: %s", r.Verdict)
	}
}

// A service that fails for everyone, or that no network reaches
// post-quantum, is not blamed on one path.
func TestSuspectPathNeedsContrast(t *testing.T) {
	cov := newCoverage()
	at := time.Unix(1767225600, 0)
	for i := 0; i < 3; i++ {
		cov.note("tls://down.example.com:443", "10.1.0.1", at, outFailed, "reset")
		cov.note("tls://down.example.com:443", "10.2.0.1", at, outFailed, "reset")
		cov.note("tls://down.example.com:443", "10.2.0.1", at, outPQ, "")
		cov.note("tls://classic.example.com:443", "10.3.0.1", at, outFailed, "reset")
		cov.note("tls://classic.example.com:443", "10.4.0.1", at, outClassical, "")
	}
	if sp := cov.result().SuspectPaths; len(sp) != 1 || sp[0].Client != "10.1.0.0/24" || sp[0].Confidence != "medium" || !strings.Contains(sp[0].Errors, "reset (3)") {
		t.Fatalf("%+v", sp)
	}
}

// Review HR-3: a server name a client chose never becomes part of a
// suggested command or a location unless it is a real host name; control
// characters fall back to the server address.
func TestSuspectPathCommandFromClientNames(t *testing.T) {
	for in, want := range map[string]string{
		"tls://app.example.com:443":        "rewrap pqcheck tls://app.example.com:443",
		"tls://10.0.0.1:8443":              "rewrap pqcheck tls://10.0.0.1:8443",
		"tls://[2001:db8::1]:443":          "rewrap pqcheck tls://[2001:db8::1]:443",
		"tls://x.example.com$(id):443":     "",
		"tls://x.example.com;rm -rf /:443": "",
		"tls://-oProxyCommand=evil:443":    "",
		"ssh://app.example.com:22":         "",
		"tls://app.example.com:99999":      "",
	} {
		if got := PQCheckCommand(in); got != want {
			t.Errorf("PQCheckCommand(%q) = %q, want %q", in, got, want)
		}
	}
	o := NewObserver()
	o.addTLS(tlsRecord{server: "192.0.2.7", port: "443", sni: "x.example.com$(id)", version: "TLSv13", group: "x25519", established: true})
	o.addTLS(tlsRecord{server: "192.0.2.8", port: "443", sni: "a\x1b[31mb", version: "TLSv13", group: "x25519", established: true})
	for _, s := range o.cov.result().Services {
		if strings.ContainsAny(s.Location, "$(\x1b") {
			t.Errorf("client-chosen name in a location: %q", s.Location)
		}
	}
	if len(o.tls) != 2 || o.tls[endpointKey{"192.0.2.7", "443"}] == nil {
		t.Errorf("unsafe names should fall back to the server address: %v", o.tls)
	}
}

// Review HR-7: NaN, Inf, huge numbers and far-off dates are not log times.
func TestImpossibleLogTimes(t *testing.T) {
	for _, s := range []string{"NaN", "Inf", "-Inf", "1e30", "-5", "99999999999", "1800-01-01T00:00:00Z", "9999-12-31T00:00:00Z"} {
		if got := zeekTime(s); !got.IsZero() {
			t.Errorf("zeekTime(%q) = %v, want none", s, got)
		}
	}
	for _, s := range []string{"1798725600.5", "2026-12-30T10:00:00Z"} {
		if zeekTime(s).Year() != 2026 {
			t.Errorf("zeekTime(%q) = %v", s, zeekTime(s))
		}
	}
}

// Review HR-23: ValidHost takes real host names and IP addresses only.
func TestValidHostStrict(t *testing.T) {
	for _, ok := range []string{"pay.example.com", "a-b.example.com", "_dmarc.example.com", "xn--bcher-kva.example", "10.0.0.1", "2001:db8::1", "localhost"} {
		if !ValidHost(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"_", "a..b", "foo-", "-foo", "12345", "1.2.3", ".example.com", strings.Repeat("a", 64) + ".com", "fe80::1%eth0", "a b", "x$(id)"} {
		if ValidHost(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}
