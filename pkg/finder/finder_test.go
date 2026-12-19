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
