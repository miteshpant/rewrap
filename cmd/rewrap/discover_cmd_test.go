//go:build !rewrap_scanner && !rewrap_remediator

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
