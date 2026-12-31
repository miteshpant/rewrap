package finder

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/pkg/sources"
)

func TestAddMergesDuplicates(t *testing.T) {
	f := New()
	f.Add(sources.Source{Type: "tls", Location: "tls://a.example:443", FoundBy: "traffic", Labels: map[string]string{"observed_clients": "3"}})
	f.Add(sources.Source{Type: "tls", Location: "tls://a.example:443", FoundBy: "cmdb", System: "payroll", Owner: "ana"})
	f.Add(sources.Source{Type: "tls", Location: "tls://a.example:443", FoundBy: "cmdb"})
	f.Add(sources.Source{Type: "postgres", Location: "postgres://u:pw@db/app"}) // a password: skipped
	l := f.List("test")
	if len(l.Sources) != 1 {
		t.Fatalf("got %+v", l.Sources)
	}
	s := l.Sources[0]
	if s.FoundBy != "traffic,cmdb" || s.System != "payroll" || s.Owner != "ana" || s.Labels["observed_clients"] != "3" {
		t.Fatalf("merged: %+v", s)
	}
	if len(f.Skipped()) != 1 {
		t.Fatalf("skipped: %v", f.Skipped())
	}
	if err := l.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestKubernetesJSONKubeconfig(t *testing.T) {
	p := filepath.Join(t.TempDir(), "kc.json")
	os.WriteFile(p, []byte(`{"current-context":"a","contexts":[{"name":"b","context":{"cluster":"cb"}},{"name":"a","context":{"cluster":"ca"}}],"clusters":[{"name":"ca","cluster":{"server":"https://10.0.0.1:6443"}}]}`), 0o600)
	f := New()
	if err := f.Kubernetes(context.Background(), p, nil); err != nil {
		t.Fatal(err)
	}
	l := f.List("test")
	if len(l.Sources) != 2 || l.Sources[0].Location != "k8s://a" || l.Sources[0].Labels["k8s-server"] != "10.0.0.1:6443" || l.Sources[1].Labels["cluster"] != "cb" {
		t.Fatalf("%+v", l.Sources)
	}
}

func TestTraffic(t *testing.T) {
	f := New()
	logs, _ := filepath.Abs("../netscan/testdata/traffic/decryption.csv")
	ssh, _ := filepath.Abs("../netscan/testdata/traffic/ssh.log")
	if err := f.Traffic([]string{logs, ssh, filepath.Join(t.TempDir(), "missing.log")}); err != nil {
		t.Fatal(err)
	}
	l := f.List("test")
	got := map[string]sources.Source{}
	for _, s := range l.Sources {
		got[s.Location] = s
	}
	fw, ok := got["tls://fw.example.com:443"]
	if !ok || fw.FoundBy != "traffic" || fw.Labels["observed_connections"] != "2" || fw.Labels["observed_pq"] != "1" {
		t.Fatalf("fw.example.com: %+v\nall: %+v", fw, l.Sources)
	}
	if _, ok := got["tls://old.example.com:443"]; !ok {
		t.Error("old.example.com not found")
	}
	if got[logs].Type != sources.TypeLogs {
		t.Error("the log file itself is not a logs source")
	}
	n := 0
	for _, s := range l.Sources {
		if s.Type == sources.TypeSSH {
			n++
		}
	}
	if n == 0 {
		t.Error("no SSH servers from ssh.log")
	}
	if len(f.Skipped()) == 0 {
		t.Error("the missing log was not reported")
	}
	if err := l.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestCMDB(t *testing.T) {
	data, err := os.ReadFile("../plan/testdata/cmdb.csv")
	if err != nil {
		t.Fatal(err)
	}
	hp, err := ParseHostPorts("tls:443,ssh:22")
	if err != nil {
		t.Fatal(err)
	}
	f := New()
	if err := f.CMDB(data, "cmdb.csv", hp); err != nil {
		t.Fatal(err)
	}
	got := map[string]sources.Source{}
	for _, s := range f.List("test").Sources {
		got[s.Location] = s
	}
	api := got["tls://pay-api-01.corp.example.com:443"]
	if api.System != "Payments API" || api.Owner != "Priya Shah" || api.FoundBy != "cmdb" {
		t.Fatalf("pay-api-01: %+v", api)
	}
	if _, ok := got["ssh://pay-api-01.corp.example.com:22"]; !ok {
		t.Error("no ssh source for a CMDB host")
	}
	if s := got["s3://payments-archive/"]; s.Type != sources.TypeS3 || s.System != "Payments API" {
		t.Errorf("bucket: %+v", s)
	}
	if _, ok := got["s3://datalake-curated/"]; !ok {
		t.Error("the second bucket of a list cell is missing")
	}
	if s := got["tls://vpn.example.com:443"]; s.Owner != "Network" {
		t.Errorf("a system with no owner should name its support group: %+v", s)
	}
	for loc := range got {
		if strings.Contains(loc, "orphan") {
			t.Error("a row without an application became a source")
		}
	}
	if !strings.Contains(strings.Join(f.Skipped(), "\n"), "rows without an application") {
		t.Errorf("skipped rows not reported: %v", f.Skipped())
	}
}

// A host found in the CMDB and in traffic is one source with both.
func TestCMDBAndTrafficMerge(t *testing.T) {
	f := New()
	f.Add(sources.Source{Type: "tls", Location: "tls://vpn.example.com:443", FoundBy: "traffic", Labels: map[string]string{"observed_connections": "9"}})
	f.CMDB([]byte("Application,Owner,Host name\nLegacy VPN,Ops,vpn.example.com\n"), "c.csv", []HostPort{{"tls", 443}})
	l := f.List("test")
	if len(l.Sources) != 1 || l.Sources[0].FoundBy != "traffic,cmdb" || l.Sources[0].System != "Legacy VPN" || l.Sources[0].Labels["observed_connections"] != "9" {
		t.Fatalf("%+v", l.Sources)
	}
}

func TestParseHostPorts(t *testing.T) {
	for _, bad := range []string{"http:80", "tls:0", "tls:70000", "tls", "ssh:x"} {
		if _, err := ParseHostPorts(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestRanges(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	closedPort := closed.Addr().(*net.TCPAddr).Port
	closed.Close()
	f := New()
	err = f.Ranges(context.Background(), []string{"127.0.0.1/32"}, RangeOptions{Ports: []HostPort{{"tls", port}, {"ssh", closedPort}}, Rate: 1000, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	got := byLocation(f.List("test"))
	want := fmt.Sprintf("tls://127.0.0.1:%d", port)
	if s, ok := got[want]; !ok || s.FoundBy != "range-probe" || s.Labels["range"] != "127.0.0.1/32" {
		t.Fatalf("got %v", got)
	}
	if len(got) != 1 {
		t.Errorf("a closed port was listed: %v", got)
	}
	// TR-19: one address, in the singular.
	if !slices.Contains(f.notes, "ranges: tried 1 address on 2 ports") {
		t.Errorf("notes: %q", f.notes)
	}
}

func TestRangesRefusesLargeRanges(t *testing.T) {
	f := New()
	if err := f.Ranges(context.Background(), []string{"10.0.0.0/8"}, RangeOptions{Ports: []HostPort{{"tls", 443}}}); err == nil {
		t.Fatal("a /8 was accepted")
	}
	if err := f.Ranges(context.Background(), []string{"10.0.0.0/24", "10.0.1.0/24"}, RangeOptions{Ports: []HostPort{{"tls", 443}}, MaxHosts: 300}); err == nil {
		t.Fatal("two ranges over the limit together were accepted")
	}
	if err := f.Ranges(context.Background(), []string{"not-a-range"}, RangeOptions{Ports: []HostPort{{"tls", 443}}}); err == nil {
		t.Fatal("a bad range was accepted")
	}
}

func TestAssign(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "agents.json")
	os.WriteFile(p, []byte(`{"agents":[
	  {"name":"east-db","labels":{"zone":"dc-east"},"types":["postgres","mysql"]},
	  {"name":"east","labels":{"zone":"dc-east"}},
	  {"name":"aws-prod","labels":{"account":"111"}}]}`), 0o644)
	agents, err := ReadAgents(p)
	if err != nil {
		t.Fatal(err)
	}
	l := &sources.List{Version: 1, Sources: []sources.Source{
		{Type: "postgres", Location: "postgres://db.east/app", Labels: map[string]string{"zone": "dc-east"}},
		{Type: "tls", Location: "tls://web.east:443", Labels: map[string]string{"zone": "dc-east"}},
		{Type: "s3", Location: "s3://b/", Labels: map[string]string{"account": "111"}},
		{Type: "aws", Location: "aws://111/eu-west-1", Labels: map[string]string{"account": "111"}}, // agents do not scan accounts
		{Type: "tls", Location: "tls://nowhere:443"},
	}}
	got, un := Assign(l, agents, false)
	if len(got["east-db"].Sources) != 1 || len(got["east"].Sources) != 1 || len(got["aws-prod"].Sources) != 1 || len(un.Sources) != 2 {
		t.Fatalf("east-db %v east %v aws %v unassigned %v", got["east-db"].Sources, got["east"].Sources, got["aws-prod"].Sources, un.Sources)
	}
	got, _ = Assign(l, agents, true)
	if len(got["east"].Sources) != 2 {
		t.Fatalf("with all, the database goes to both east agents: %v", got["east"].Sources)
	}
	os.WriteFile(p, []byte(`{"agents":[{"name":"greedy"}]}`), 0o644)
	if _, err := ReadAgents(p); err == nil {
		t.Fatal("an agent that names nothing it reaches was accepted")
	}
}

// An open port is listed by what the server says on its own (nothing is
// sent): an SSH banner makes it ssh://, a server that speaks another
// protocol first is not listed as TLS, a silent port is listed but marked
// unconfirmed. A huge --rate does not panic.
func TestRangesSniffAndHugeRate(t *testing.T) {
	serve := func(greeting string) int {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					if greeting != "" {
						c.Write([]byte(greeting))
					}
					time.Sleep(300 * time.Millisecond)
					c.Close()
				}()
			}
		}()
		return ln.Addr().(*net.TCPAddr).Port
	}
	sshPort, smtpPort, silentPort := serve("SSH-2.0-OpenSSH_9.9\r\n"), serve("220 mail.example ESMTP\r\n"), serve("")
	f := New()
	err := f.Ranges(context.Background(), []string{"127.0.0.1"}, RangeOptions{
		Ports: []HostPort{{"tls", sshPort}, {"tls", smtpPort}, {"tls", silentPort}}, Rate: 2_000_000_000, Timeout: time.Second, Listen: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	got := byLocation(f.List("test"))
	if s, ok := got[fmt.Sprintf("ssh://127.0.0.1:%d", sshPort)]; !ok || s.Type != "ssh" {
		t.Errorf("SSH banner on a tls port: %v", got)
	}
	if _, ok := got[fmt.Sprintf("tls://127.0.0.1:%d", smtpPort)]; ok {
		t.Errorf("SMTP port listed as TLS: %v", got)
	}
	if s, ok := got[fmt.Sprintf("tls://127.0.0.1:%d", silentPort)]; !ok || !strings.Contains(s.Labels["detected"], "not confirmed") {
		t.Errorf("silent port: %v", got)
	}
	if len(got) != 2 || !strings.Contains(strings.Join(f.Skipped(), "\n"), "spoke first") {
		t.Errorf("got %v skipped %v", got, f.Skipped())
	}
}
