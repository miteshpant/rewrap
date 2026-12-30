// SPDX-License-Identifier: FSL-1.1-ALv2

package netscan

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	for in, want := range map[string]string{"10.1.2.3": "10.1.2.0/24", "2001:db8:1:2:3::4": "2001:db8:1:2::/64", "": "unknown", "laptop-7": "laptop-7"} {
		if got := clientGroup(in); got != want {
			t.Errorf("clientGroup(%q) = %q, want %q", in, got, want)
		}
	}
}
