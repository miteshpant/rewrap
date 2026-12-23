//go:build !rewrap_remediator && !rewrap_finder && !rewrap_agentwatch

package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miteshpant/rewrap/pkg/scan"
)

func TestScanSources(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	if err := os.Mkdir(data, 0o755); err != nil {
		t.Fatal(err)
	}
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der := x509.MarshalPKCS1PrivateKey(k)
	if err := os.WriteFile(filepath.Join(data, "old.key"), pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	list := `{"version":1,"sources":[
	  {"id":"keys","type":"path","location":"` + data + `","system":"payroll"},
	  {"id":"dc1","type":"windows","location":"windows://dc1.corp.example.com"},
	  {"id":"db","type":"postgres","location":"postgres://scanner@127.0.0.1:1/app","credential":"env:REWRAP_TEST_UNSET_PG"}
	]}`
	lp := filepath.Join(dir, "sources.json")
	if err := os.WriteFile(lp, []byte(list), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "scan.json")
	code, msg := runCLI("scan", "--sources", lp, "-o", out)
	if code != exitOK {
		t.Fatalf("exit %d\n%s", code, msg)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var res scan.Result
	if err := json.Unmarshal(b, &res); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range res.Findings {
		if strings.HasSuffix(f.Location, "old.key") {
			found = f.Labels["source_id"] == "keys" && f.Labels["system"] == "payroll"
		}
	}
	if !found {
		t.Fatalf("the RSA key was not found with its source labels: %s", b)
	}
	errs := strings.Join(res.ErrorList, "\n")
	for _, want := range []string{"dc1 (windows://dc1.corp.example.com): not scanned: windows sources are scanned with `" + progName + " windows`", "db (postgres://scanner@127.0.0.1:1/app): not scanned: credential env:REWRAP_TEST_UNSET_PG"} {
		if !strings.Contains(errs, want) {
			t.Errorf("errors do not say %q:\n%s", want, errs)
		}
	}
	if res.Assessment == scan.AssessmentComplete {
		t.Error("a result with sources not scanned is marked complete")
	}
}

// A database password named by a credential reference never appears in the
// result, even when the connection fails.
func TestScanSourcesKeepsSecretsOut(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("REWRAP_TEST_PG", "Sup3r-s3cret")
	list := `{"version":1,"sources":[{"type":"postgres","location":"postgres://scanner@127.0.0.1:1/app?connect_timeout=1","credential":"env:REWRAP_TEST_PG"}]}`
	lp := filepath.Join(dir, "sources.json")
	if err := os.WriteFile(lp, []byte(list), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "scan.json")
	code, msg := runCLI("scan", "--sources", lp, "-o", out)
	b, _ := os.ReadFile(out)
	if strings.Contains(msg+string(b), "Sup3r-s3cret") {
		t.Fatalf("the password leaked (exit %d):\n%s\n%s", code, msg, b)
	}
}

func TestScanSourcesUsage(t *testing.T) {
	if code, _ := runCLI("scan", "--sources", "x.json", "/tmp"); code != exitUsage {
		t.Fatalf("--sources with a location: exit %d", code)
	}
}

// A k8s source is scanned with its own kubeconfig; an unreachable cluster is
// an error in the result, not a failed run.
func TestScanSourcesKubernetes(t *testing.T) {
	dir := t.TempDir()
	kc := filepath.Join(dir, "kc.json")
	os.WriteFile(kc, []byte(`{"current-context":"dev","contexts":[{"name":"dev","context":{"cluster":"dev","user":"dev"}}],"clusters":[{"name":"dev","cluster":{"server":"https://127.0.0.1:1"}}],"users":[{"name":"dev","user":{"token":"t"}}]}`), 0o600)
	lp := filepath.Join(dir, "sources.json")
	os.WriteFile(lp, []byte(`{"version":1,"sources":[{"type":"k8s","location":"k8s://dev","labels":{"kubeconfig":"`+kc+`"}}]}`), 0o644)
	out := filepath.Join(dir, "scan.json")
	if code, msg := runCLI("scan", "--sources", lp, "-o", out); code != exitOK {
		t.Fatalf("exit %d\n%s", code, msg)
	}
	b, _ := os.ReadFile(out)
	var res scan.Result
	json.Unmarshal(b, &res)
	if res.Summary.Errors == 0 || res.Assessment == scan.AssessmentComplete {
		t.Fatalf("an unreachable cluster was not reported: %s", b)
	}
}
