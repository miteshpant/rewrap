//go:build !rewrap_scanner && !rewrap_remediator && !rewrap_agentwatch

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miteshpant/rewrap/pkg/sources"
)

const testKubeconfig = `{
  "current-context": "kind-dev",
  "contexts": [
    {"name": "kind-dev", "context": {"cluster": "kind-dev", "user": "dev"}},
    {"name": "arn:aws:eks:eu-west-1:123456789012:cluster/payments", "context": {"cluster": "eks-payments", "user": "eks"}}
  ],
  "clusters": [
    {"name": "kind-dev", "cluster": {"server": "https://127.0.0.1:1"}},
    {"name": "eks-payments", "cluster": {"server": "https://ABC.gr7.eu-west-1.eks.amazonaws.com"}}
  ],
  "users": [{"name": "dev", "user": {"token": "not-a-real-token"}}, {"name": "eks", "user": {"token": "x"}}]
}`

func writeKubeconfig(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "kubeconfig.json")
	if err := os.WriteFile(p, []byte(testKubeconfig), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDiscoverKubernetes(t *testing.T) {
	kc := writeKubeconfig(t)
	out := filepath.Join(t.TempDir(), "sources.json")
	code, msg := runCLI("discover", "--kubernetes", "--kubeconfig", kc, "-o", out)
	if code != exitOK || !strings.Contains(msg, "Found 2 sources: k8s 2") {
		t.Fatalf("exit %d\n%s", code, msg)
	}
	l, err := sources.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Sources) != 2 || l.Sources[0].Location != "k8s://arn:aws:eks:eu-west-1:123456789012:cluster/payments" ||
		l.Sources[0].Labels["k8s-server"] != "ABC.gr7.eu-west-1.eks.amazonaws.com" || l.Sources[1].Labels["kubeconfig"] != kc {
		t.Fatalf("sources: %+v", l.Sources)
	}
	b, _ := os.ReadFile(out)
	if strings.Contains(string(b), "not-a-real-token") {
		t.Fatal("a credential from the kubeconfig was copied into the source list")
	}
	// Only the contexts named, and a name that is not there is reported.
	code, msg = runCLI("discover", "--context", "kind-dev", "--context", "nope", "--kubeconfig", kc, "-o", out)
	if code != exitOK || !strings.Contains(msg, "Found 1 source: k8s 1") || !strings.Contains(msg, `k8s context "nope" is not in the kubeconfig`) {
		t.Fatalf("exit %d\n%s", code, msg)
	}
}

func TestDiscoverNeedsSomewhereToLook(t *testing.T) {
	if code, _ := runCLI("discover"); code != exitUsage {
		t.Fatalf("exit %d", code)
	}
}

// Logs in, a source list out, and the scanner reads the logs source back.
func TestDiscoverTrafficThenScan(t *testing.T) {
	logs, _ := filepath.Abs("../../pkg/netscan/testdata/traffic/decryption.csv")
	out := filepath.Join(t.TempDir(), "sources.json")
	code, msg := runCLI("discover", "--traffic", logs, "-o", out)
	if code != exitOK || !strings.Contains(msg, "logs 1") || !strings.Contains(msg, "tls ") {
		t.Fatalf("exit %d\n%s", code, msg)
	}
	// The hint names a binary that has the scan command: rewrap itself,
	// or rewrap-scanner from rewrap-finder.
	want := "Scan them with: rewrap-scanner scan --sources"
	if _, ok := commands["scan"]; ok {
		want = "Scan them with: " + progName + " scan --sources"
	}
	if !strings.Contains(msg, want) {
		t.Fatalf("hint: want %q in\n%s", want, msg)
	}
	l, err := sources.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	// Scan only the logs source: endpoint probes would need the network.
	var keep []sources.Source
	for _, s := range l.Sources {
		if s.Type == sources.TypeLogs {
			keep = append(keep, s)
		}
	}
	l.Sources = keep
	f, _ := os.Create(out)
	sources.Write(f, l)
	f.Close()
	if !hasCommand("scan") {
		return // rewrap-finder has no scanner
	}
	report := filepath.Join(t.TempDir(), "scan.json")
	if code, msg := runCLI("scan", "--sources", out, "-o", report); code != exitOK {
		t.Fatalf("scan: exit %d\n%s", code, msg)
	}
	b, _ := os.ReadFile(report)
	if !strings.Contains(string(b), "fw.example.com") {
		t.Fatalf("the scan of the logs source has no endpoints:\n%s", b)
	}
}

func hasCommand(name string) bool { _, ok := commands[name]; return ok }

func TestDiscoverCMDB(t *testing.T) {
	cmdb, _ := filepath.Abs("../../pkg/plan/testdata/cmdb.csv")
	out := filepath.Join(t.TempDir(), "sources.json")
	code, msg := runCLI("discover", "--cmdb", cmdb, "--host-ports", "tls:443", "-o", out)
	if code != exitOK || !strings.Contains(msg, "s3 ") || !strings.Contains(msg, "tls ") || !strings.Contains(msg, "skipped: cmdb cmdb.csv:") {
		t.Fatalf("exit %d\n%s", code, msg)
	}
	if code, _ := runCLI("discover", "--cmdb", cmdb, "--host-ports", "http:80"); code != exitUsage {
		t.Fatalf("a bad --host-ports: exit %d", code)
	}
}

func TestReconcileCommand(t *testing.T) {
	dir := t.TempDir()
	cmdb := filepath.Join(dir, "cmdb.csv")
	os.WriteFile(cmdb, []byte("Application,Owner,Host name\nPay,Ana,pay.example.com\nHR,Tom,hr.example.com\n"), 0o644)
	list := filepath.Join(dir, "sources.json")
	os.WriteFile(list, []byte(`{"version":1,"sources":[{"type":"tls","location":"tls://pay.example.com:443","found_by":"traffic"},{"type":"tls","location":"tls://shadow.example.com:443","found_by":"traffic"}]}`), 0o644)
	out := filepath.Join(dir, "r.json")
	code, msg := runCLI("reconcile", "--cmdb", cmdb, "-o", out, list)
	if code != exitOK || !strings.Contains(msg, "coverage 50%") || !strings.Contains(msg, "host:shadow.example.com") || !strings.Contains(msg, "host:hr.example.com") {
		t.Fatalf("exit %d\n%s", code, msg)
	}
	if b, _ := os.ReadFile(out); !strings.Contains(string(b), `"coverage": 0.5`) {
		t.Fatalf("%s", b)
	}
}

func TestAssignCommand(t *testing.T) {
	dir := t.TempDir()
	agents := filepath.Join(dir, "agents.json")
	os.WriteFile(agents, []byte(`{"agents":[{"name":"east","labels":{"zone":"dc-east"}}]}`), 0o644)
	list := filepath.Join(dir, "sources.json")
	os.WriteFile(list, []byte(`{"version":1,"sources":[{"type":"tls","location":"tls://a:443","labels":{"zone":"dc-east"}},{"type":"tls","location":"tls://b:443"}]}`), 0o644)
	out := filepath.Join(dir, "out")
	code, msg := runCLI("assign", "--agents", agents, "--dir", out, list)
	if code != exitOK || !strings.Contains(msg, "east: 1 source") || !strings.Contains(msg, "unassigned: 1 source that no agent reaches") || strings.Contains(msg, " them") {
		t.Fatalf("exit %d\n%s", code, msg)
	}
	l, err := sources.ReadFile(filepath.Join(out, "east.json"))
	if err != nil || len(l.Sources) != 1 || l.Sources[0].Location != "tls://a:443" {
		t.Fatalf("%v %+v", err, l)
	}
}

// Finding nothing is reported as a failure, so a script does not take a
// mistake for an empty estate.
func TestDiscoverNothingFoundFails(t *testing.T) {
	dir := t.TempDir()
	cmdb := filepath.Join(dir, "cmdb.csv")
	os.WriteFile(cmdb, []byte("Application,Owner,Path\nPayments,Priya,/srv/pay\n"), 0o644)
	code, msg := runCLI("discover", "--cmdb", cmdb, "-o", filepath.Join(dir, "sources.json"))
	if code == exitOK || !strings.Contains(msg, "found no sources") || !strings.Contains(msg, "local paths") {
		t.Fatalf("exit %d\n%s", code, msg)
	}
}
