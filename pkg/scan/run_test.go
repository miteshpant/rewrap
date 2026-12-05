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
	"io"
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
	if s := Score(Summary{}); s != 100 {
		t.Fatalf("empty score = %d, want 100", s)
	}
	bad := Summary{Findings: 10, ByRisk: map[string]int{"critical": 10}}
	if s := Score(bad); s != 0 {
		t.Fatalf("all-critical score = %d, want 0", s)
	}
}

// Harmless findings must not dilute real risk: five unencrypted RSA keys
// score the same alone as among 495 post-quantum files.
func TestScoreIsNotDiluted(t *testing.T) {
	alone := Summary{Findings: 5, ByRisk: map[string]int{"critical": 5}}
	diluted := Summary{Findings: 500, ByRisk: map[string]int{"critical": 5, "none": 495}}
	if Score(alone) != Score(diluted) {
		t.Fatalf("score diluted: %d alone, %d with harmless files", Score(alone), Score(diluted))
	}
	one := Summary{Findings: 1000, ByRisk: map[string]int{"critical": 1, "none": 999}}
	if s := Score(one); s >= 40 {
		t.Fatalf("a single critical finding scores %d; it must stay below 40", s)
	}
	if s := Score(Summary{Findings: 100, ByRisk: map[string]int{"high": 1, "none": 99}}); s >= 70 {
		t.Fatalf("a single high finding scores %d; it must stay below 70", s)
	}
	if s := Score(Summary{Findings: 3, ByRisk: map[string]int{"none": 3}}); s != 100 {
		t.Fatalf("risk-free findings score %d", s)
	}
}

// Missing evidence is never a clean bill of health.
func TestAssessment(t *testing.T) {
	cases := []struct {
		name string
		r    Result
		want string
	}{
		{"nothing scanned", Result{}, AssessmentNone},
		{"every read failed", Result{Summary: Summary{Objects: 1000, Errors: 1000}}, AssessmentNone},
		{"some reads failed", Result{Summary: Summary{Objects: 10, Errors: 1}}, AssessmentPartial},
		{"truncated", Result{Truncated: true, Summary: Summary{Objects: 5}}, AssessmentPartial},
		{"complete", Result{Summary: Summary{Objects: 5}}, AssessmentComplete},
	}
	for _, c := range cases {
		r := c.r
		r.Finish()
		if r.Assessment != c.want {
			t.Errorf("%s: assessment %q, want %q", c.name, r.Assessment, c.want)
		}
		if c.want == AssessmentNone && r.Score != 0 {
			t.Errorf("%s: score %d; unassessed results must not score as safe", c.name, r.Score)
		}
	}
}

func TestUnreadableTreeIsNotClean(t *testing.T) {
	st := failingStore{n: 1000}
	res, err := Run(context.Background(), st, RunOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Assessment != AssessmentNone || res.Score != 0 {
		t.Fatalf("1000 unreadable objects: assessment %q score %d", res.Assessment, res.Score)
	}
}

type failingStore struct{ n int }

func (f failingStore) Walk(ctx context.Context, fn func(store.Object) error) error {
	for i := 0; i < f.n; i++ {
		if err := fn(store.Object{Key: fmt.Sprint(i), Size: 10}); err != nil {
			return err
		}
	}
	return nil
}
func (failingStore) ReadHead(context.Context, string, int) ([]byte, map[string]string, error) {
	return nil, nil, fmt.Errorf("AccessDenied")
}
func (failingStore) URL(k string) string { return "s3://b/" + k }
func (failingStore) Open(context.Context, string) (io.ReadCloser, error) {
	return nil, fmt.Errorf("AccessDenied")
}
func (failingStore) Put(context.Context, string, io.Reader, int64) error {
	return fmt.Errorf("read-only")
}
func (failingStore) Delete(context.Context, string) error { return fmt.Errorf("read-only") }

func TestRunCancel(t *testing.T) {
	st, _ := store.Open(context.Background(), writeTree(t, map[string][]byte{"a": []byte("x")}))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Run(ctx, st, RunOptions{}); err == nil {
		t.Fatal("cancelled scan returned no error")
	}
}

func TestUnreadableDirectoryMakesScanPartial(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read everything")
	}
	dir := writeTree(t, map[string][]byte{"ok.txt": []byte("x"), "locked/secret.gpg": []byte("x")})
	os.Chmod(filepath.Join(dir, "locked"), 0)
	defer os.Chmod(filepath.Join(dir, "locked"), 0o755)
	st, _ := store.Open(context.Background(), dir)
	res, err := Run(context.Background(), st, RunOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Summary.Errors == 0 || res.Assessment != AssessmentPartial {
		t.Fatalf("unreadable directory hidden: errors %d assessment %q", res.Summary.Errors, res.Assessment)
	}
}
