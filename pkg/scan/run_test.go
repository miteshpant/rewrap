package scan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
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
	huge := Summary{Findings: 5000, ByRisk: map[string]int{"critical": 5000}}
	if s := Score(huge); s != 0 {
		t.Fatalf("5000 critical findings score %d, want 0", s)
	}
}

// The score must keep telling estates apart and show progress: 4 critical
// findings and 40 must not both read 0, and fixing one finding must raise
// it, while any critical finding still holds it below 40.
func TestScoreDoesNotSaturate(t *testing.T) {
	crit := func(c int) int { return Score(Summary{Findings: c, ByRisk: map[string]int{"critical": c}}) }
	prev := 40
	for c := 1; c <= 60; c++ {
		if s := crit(c); s >= 40 || s > prev {
			t.Fatalf("%d critical findings score %d (previous %d): must stay below 40 and never rise as findings grow", c, s, prev)
		} else {
			prev = s
		}
	}
	if crit(4) < 25 || crit(40) < 1 || crit(4)-crit(40) < 20 {
		t.Fatalf("4 critical score %d, 40 score %d: the scale saturates", crit(4), crit(40))
	}
	// The demo data: 10 critical, 2 high, 1 medium of 14 protected objects.
	demo := Summary{Findings: 14, ByRisk: map[string]int{"critical": 10, "high": 2, "medium": 1, "none": 1}}
	fixed := Summary{Findings: 14, ByRisk: map[string]int{"critical": 9, "high": 2, "medium": 1, "none": 2}}
	if s := Score(demo); s < 1 || s >= 40 {
		t.Fatalf("demo scores %d; want a low but non-zero score below 40", s)
	}
	if Score(fixed) <= Score(demo) {
		t.Fatalf("fixing a critical finding did not raise the score: %d -> %d", Score(demo), Score(fixed))
	}
}

func TestScoreReason(t *testing.T) {
	for _, c := range []struct {
		s    Summary
		want string
	}{
		{Summary{Findings: 14, ByRisk: map[string]int{"critical": 10, "high": 2, "none": 2}}, "Held below 40 by 10 critical findings"},
		{Summary{Findings: 3, ByRisk: map[string]int{"high": 1, "none": 2}}, "Held below 70 by 1 high finding"},
		{Summary{Findings: 3, ByRisk: map[string]int{"medium": 2, "none": 1}}, "Held below 90 by 2 medium findings"},
		{Summary{Findings: 3, ByRisk: map[string]int{"none": 3}}, "No quantum-vulnerable or weak cryptography found"},
		{Summary{}, ""},
	} {
		if got := ScoreReason(c.s); !strings.HasPrefix(got, c.want) {
			t.Errorf("ScoreReason(%v) = %q, want prefix %q", c.s.ByRisk, got, c.want)
		}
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

// SCF-23: lists are written as [] in JSON, never null.
func TestJSONListsNotNull(t *testing.T) {
	res := NewResult("x", Options{})
	res.Add(Finding{Format: FormatPrivateKey}, 0)
	res.Finish()
	b, _ := json.Marshal(res)
	if strings.Contains(string(b), "null") {
		t.Errorf("null in %s", b)
	}
	empty := NewResult("y", Options{})
	empty.Finish()
	if b, _ := json.Marshal(empty); !strings.Contains(string(b), `"findings":[]`) {
		t.Errorf("no findings: %s", b)
	}
}

// Review SCF-16: findings in test code are counted and listed but never
// scored; the reason says so. Adversarial: a test-code finding cannot lift
// a score that real findings hold down, and a summary claiming more
// test-code findings than it has cannot raise the score past them.
func TestTestCodeNotScored(t *testing.T) {
	r := NewResult("/repo", Options{})
	crit := Finding{Location: "/repo/src/test/java/KeyTest.java", Format: "Source code", Risk: algo.RiskCritical, QuantumVulnerable: true, Labels: map[string]string{"test_code": "yes"}}
	r.Add(crit, algo.RiskNone)
	if r.Summary.ByRisk["critical"] != 1 || r.Summary.TestCode["critical"] != 1 || len(r.Findings) != 1 {
		t.Fatalf("summary %+v", r.Summary)
	}
	if s := Score(r.Summary); s != 100 {
		t.Errorf("score with only test-code findings: %d", s)
	}
	if !strings.Contains(ScoreReason(r.Summary), "test code") {
		t.Errorf("reason: %q", ScoreReason(r.Summary))
	}
	r.Add(Finding{Location: "/repo/src/main/java/Crypto.java", Format: "Source code", Risk: algo.RiskHigh, QuantumVulnerable: true}, algo.RiskNone)
	if s := Score(r.Summary); s >= 70 || s == 0 {
		t.Errorf("a real high finding must still hold the score below 70: %d", s)
	}
	forged := Summary{ByRisk: map[string]int{"critical": 1}, TestCode: map[string]int{"critical": 5}}
	if Score(forged) != 100 || Score(Summary{ByRisk: map[string]int{"critical": 2}, TestCode: map[string]int{"critical": 1}}) >= 40 {
		t.Error("test-code counts are not bounded by the findings they describe")
	}
}

// Review SCF-16: only source code in tests is exempt; a key in a folder
// named "test" (maybe production: /data/test-env) still counts.
func TestTestCodeOnlySourceCode(t *testing.T) {
	r := NewResult("/data", Options{})
	r.Add(Finding{Location: "/data/test-env/server.key", Format: "Private key", Risk: algo.RiskCritical, QuantumVulnerable: true, Labels: map[string]string{"test_code": "yes"}}, algo.RiskNone)
	if s := Score(r.Summary); s >= 40 {
		t.Errorf("a key in a test-named folder was exempt: score %d", s)
	}
}

// Review PF-4: only the path below the scanned root decides test code, and
// the Java test-class rule applies to Java and Kotlin only.
func TestTestCodeRelativeToRoot(t *testing.T) {
	code := func(loc string) Finding {
		return Finding{Location: loc, Format: FormatCode, Risk: algo.RiskHigh, QuantumVulnerable: true, Labels: map[string]string{"test_code": "yes"}}
	}
	for root, loc := range map[string]string{
		"/srv/ab-testing":                     "/srv/ab-testing/app/keys.rb",
		"/home/runner/work/payments-e2e/repo": "/home/runner/work/payments-e2e/repo/lib/sign.rb",
		"/srv/mock-bank-gateway":              "/srv/mock-bank-gateway/lib/sign.rb",
		"/srv/app":                            "/srv/app/lib/TestHarness.rb",
		`C:\Testing\App`:                      `C:\Testing\App\sign.rb`,
	} {
		if IsTestCode(code(loc), root) {
			t.Errorf("%s under %s counted as test code", loc, root)
		}
	}
	for root, loc := range map[string]string{
		"/repo":      "/repo/src/test/java/KeyTest.java",
		"/repo/":     "/repo/pkg/x/sign_test.go",
		"/srv/app":   "/srv/app/spec/handlers_spec.rb",
		"/srv/other": "/elsewhere/KeyTest.java", // not under root: its file name
	} {
		if !IsTestCode(code(loc), root) {
			t.Errorf("%s under %s not counted as test code", loc, root)
		}
	}
}
