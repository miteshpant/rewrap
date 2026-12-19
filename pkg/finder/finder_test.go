package finder

import (
	"context"
	"os"
	"path/filepath"
	"testing"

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
