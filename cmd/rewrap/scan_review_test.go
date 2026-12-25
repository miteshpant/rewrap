//go:build !rewrap_scanner && !rewrap_remediator && !rewrap_finder && !rewrap_agentwatch

package main

import (
	"archive/zip"
	"bytes"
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

// SCF-12: names from scanned content cannot drive the terminal: escape
// sequences, carriage returns and direction overrides in a file or member
// name are shown escaped.
func TestScanTableEscapesNames(t *testing.T) {
	dir := t.TempDir()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	w, _ := zw.Create("\x1b[2K\rnone  Private key  ML-KEM-768  safe.pem\u202e")
	w.Write([]byte(testRSAKeyPEM(t)))
	zw.Close()
	os.WriteFile(filepath.Join(dir, "a.zip"), b.Bytes(), 0o644)
	r := cli(t, "", "scan", dir)
	if strings.ContainsAny(r.stdout, "\x1b\r\u202e") || !strings.Contains(r.stdout, `a.zip!\x1b[2K\x0dnone`) || !strings.Contains(r.stdout, `safe.pem\u202e`) {
		t.Fatalf("raw control characters in the table:\n%q", r.stdout)
	}
	if got := printable("ok/\u009bname\xff"); got != `ok/\u009bname\ufffd` {
		t.Errorf("printable: %q", got)
	}
}
