package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// SCF-11: directories skipped by name are said in the summary, and
// --all-dirs scans them.
func TestScanAllDirs(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "node_modules", "p"), 0o755)
	os.WriteFile(filepath.Join(dir, "node_modules", "p", "k.pem"), []byte(testRSAKeyPEM(t)), 0o600)
	r := cli(t, "", "scan", dir)
	if !strings.Contains(r.stdout, "Skipped 1 directory by name (node_modules); --all-dirs includes them.") || !strings.Contains(r.stdout, "No findings.") {
		t.Fatalf("default scan:\n%s", r.stdout)
	}
	r = cli(t, "", "scan", "--all-dirs", dir)
	if !strings.Contains(r.stdout, "node_modules/p/k.pem") || strings.Contains(r.stdout, "Skipped 1 directory") {
		t.Fatalf("--all-dirs:\n%s", r.stdout)
	}
}

func testRSAKeyPEM(t *testing.T) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}))
}
