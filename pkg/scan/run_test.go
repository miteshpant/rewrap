package scan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/store"
)

func writeTree(t *testing.T, files map[string][]byte) string {
	t.Helper()
	root := t.TempDir()
	for k, v := range files {
		p := filepath.Join(root, filepath.FromSlash(k))
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, v, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestRunAggregates(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	files := map[string][]byte{
		"readme.txt":         []byte("nothing to see"),
		"keys/server.key":    pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rk)}),
		"certs/site.crt":     pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: selfSigned(t, ek, &ek.PublicKey, time.Now().Add(time.Hour))}),
		"tokens/a.jwe":       []byte(jwe(`{"alg":"dir","enc":"A256GCM"}`)),
		"backups/db.zip":     zipHeader(1, 0),
		"node_modules/x.pem": pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rk)}),
	}
	st, err := store.Open(context.Background(), writeTree(t, files))
	if err != nil {
		t.Fatal(err)
	}
	res, err := Run(context.Background(), st, RunOptions{Options: Options{SecrecyYears: 5}, Workers: 4})
	if err != nil {
		t.Fatal(err)
	}
	s := res.Summary
	if s.Objects != 5 {
		t.Fatalf("objects = %d, want 5 (node_modules excluded)", s.Objects)
	}
	if s.Findings != 4 || len(res.Findings) != 4 {
		t.Fatalf("findings = %d", s.Findings)
	}
	if s.QuantumVulnerable != 2 {
		t.Fatalf("quantum vulnerable = %d, want 2 (RSA key, ECDSA cert)", s.QuantumVulnerable)
	}
	if s.ByRisk["critical"] != 1 || s.ByFormat[FormatZip] != 1 {
		t.Fatalf("by risk %v by format %v", s.ByRisk, s.ByFormat)
	}
	// Sorted by risk, highest first.
	for i := 1; i < len(res.Findings); i++ {
		if res.Findings[i].Risk > res.Findings[i-1].Risk {
			t.Fatal("findings not sorted by risk")
		}
	}
	if res.Findings[0].Location == "" || res.Findings[0].Size == 0 {
		t.Fatalf("location/size missing: %+v", res.Findings[0])
	}
	if res.Score < 0 || res.Score > 100 {
		t.Fatalf("score %d out of range", res.Score)
	}
}

func TestRunMinRiskAndLimit(t *testing.T) {
	files := map[string][]byte{}
	for i := 0; i < 20; i++ {
		files[fmt.Sprintf("t%02d.jwe", i)] = []byte(jwe(`{"alg":"dir","enc":"A256GCM"}`))
	}
	files["z.zip"] = zipHeader(1, 0)
	st, _ := store.Open(context.Background(), writeTree(t, files))
	res, _ := Run(context.Background(), st, RunOptions{MinRisk: algo.RiskHigh})
	if len(res.Findings) != 1 || res.Summary.Findings != 21 {
		t.Fatalf("min-risk filter: listed %d, counted %d", len(res.Findings), res.Summary.Findings)
	}
	res, _ = Run(context.Background(), st, RunOptions{MaxObjects: 5})
	if res.Summary.Objects != 5 || !res.Truncated {
		t.Fatalf("max objects: %d truncated=%v", res.Summary.Objects, res.Truncated)
	}
}

func TestScoreBounds(t *testing.T) {
	if s := score(Summary{}); s != 100 {
		t.Fatalf("empty score = %d, want 100", s)
	}
	bad := Summary{Findings: 10, ByRisk: map[string]int{"critical": 10}}
	if s := score(bad); s != 0 {
		t.Fatalf("all-critical score = %d, want 0", s)
	}
}

func TestRunCancel(t *testing.T) {
	st, _ := store.Open(context.Background(), writeTree(t, map[string][]byte{"a": []byte("x")}))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Run(ctx, st, RunOptions{}); err == nil {
		t.Fatal("cancelled scan returned no error")
	}
}
