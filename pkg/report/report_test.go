package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

func sample() *scan.Result {
	return &scan.Result{
		Tool: "rewrap", Version: "test", Source: "s3://backups/", Score: 42, Secrecy: 10,
		Started: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), Finished: time.Date(2026, 12, 1, 10, 0, 5, 0, time.UTC),
		Summary: scan.Summary{Objects: 120, Bytes: 5 << 20, Findings: 2, QuantumVulnerable: 1,
			ByRisk: map[string]int{"critical": 1, "none": 1}, ByFormat: map[string]int{"OpenPGP message": 1, "RWP": 1},
			ByMigrate: map[string]int{"decrypt-reencrypt": 1, "rewrap": 1}},
		Findings: []scan.Finding{
			{Location: "s3://backups/<script>alert(1)</script>.gpg", Format: "OpenPGP message", Risk: algo.RiskCritical,
				QuantumVulnerable: true, Algorithms: []algo.Info{algo.Classify("RSA-2048")}, Advice: "re-wrap", Migrate: "decrypt-reencrypt"},
			{Location: "s3://backups/ok.rwp", Format: "RWP", Risk: algo.RiskNone, Algorithms: []algo.Info{algo.Classify("X25519MLKEM768")}, Migrate: "rewrap"},
		},
	}
}

func TestJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := JSON(&buf, sample()); err != nil {
		t.Fatal(err)
	}
	var back scan.Result
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	if back.Score != 42 || len(back.Findings) != 2 || back.Findings[0].Risk != algo.RiskCritical {
		t.Fatalf("round trip lost data: %+v", back)
	}
	if !strings.Contains(buf.String(), `"risk": "critical"`) {
		t.Fatal("risk not serialized by name")
	}
}

func TestHTML(t *testing.T) {
	var buf bytes.Buffer
	if err := HTML(&buf, sample()); err != nil {
		t.Fatal(err)
	}
	h := buf.String()
	for _, want := range []string{"<!DOCTYPE html>", "Quantum Exposure Report", "42", "s3://backups/", "RSA-2048", "critical", "120"} {
		if !strings.Contains(h, want) {
			t.Errorf("HTML missing %q", want)
		}
	}
	if strings.Contains(h, "<script>alert(1)</script>") {
		t.Fatal("location not escaped")
	}
	if !strings.Contains(h, ">ok.rwp<") {
		t.Error("locations should be shown relative to the scanned source")
	}
	if !strings.Contains(h, "No action needed") {
		t.Error("risk-free findings should say no action is needed")
	}
	if strings.Contains(h, "http://") || strings.Contains(h, "https://cdn") {
		t.Fatal("report must be self-contained (no external resources)")
	}
}

func TestSARIF(t *testing.T) {
	var buf bytes.Buffer
	if err := SARIF(&buf, sample()); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []struct {
				RuleID string `json:"ruleId"`
				Level  string `json:"level"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 {
		t.Fatalf("bad SARIF %+v", doc)
	}
	// Risk-free findings are not reported as SARIF results.
	if len(doc.Runs[0].Results) != 1 || doc.Runs[0].Results[0].Level != "error" {
		t.Fatalf("results %+v", doc.Runs[0].Results)
	}
}

func TestCSV(t *testing.T) {
	var buf bytes.Buffer
	if err := CSV(&buf, sample()); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "location,format,risk") {
		t.Fatalf("csv = %q", buf.String())
	}
}

func TestWriteByName(t *testing.T) {
	var cdx bytes.Buffer
	if err := Write(&cdx, "cyclonedx", sample()); err != nil || !strings.Contains(cdx.String(), `"bomFormat": "CycloneDX"`) {
		t.Fatalf("cyclonedx: %v", err)
	}
	if FormatForPath("x.cdx.json") != "cyclonedx" {
		t.Fatal("FormatForPath cdx")
	}
	for _, f := range []string{"json", "html", "sarif", "csv"} {
		var buf bytes.Buffer
		if err := Write(&buf, f, sample()); err != nil || buf.Len() == 0 {
			t.Fatalf("%s: %v", f, err)
		}
	}
	if err := Write(&bytes.Buffer{}, "pdf", sample()); err == nil {
		t.Fatal("unknown format accepted")
	}
	if FormatForPath("r.html") != "html" || FormatForPath("r.sarif") != "sarif" || FormatForPath("x") != "json" {
		t.Fatal("FormatForPath")
	}
}

func TestSARIFRegionsAndRelativePaths(t *testing.T) {
	r := &scan.Result{Source: "/repo", Version: "t", Findings: []scan.Finding{
		{Location: "/repo/src/main.go", Line: 12, Format: scan.FormatCode, Risk: algo.RiskHigh, Algorithms: []algo.Info{algo.Classify("RSA")}},
	}}
	var buf bytes.Buffer
	SARIF(&buf, r)
	var doc struct {
		Runs []struct {
			Results []struct {
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI string } `json:"artifactLocation"`
						Region           *struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	json.Unmarshal(buf.Bytes(), &doc)
	loc := doc.Runs[0].Results[0].Locations[0].PhysicalLocation
	if loc.ArtifactLocation.URI != "src/main.go" || loc.Region == nil || loc.Region.StartLine != 12 {
		t.Fatalf("sarif location %+v region %+v", loc.ArtifactLocation, loc.Region)
	}
}

func TestMarkdown(t *testing.T) {
	r := sample()
	r.Findings[0].Location = "s3://backups/a|b.gpg"
	var buf bytes.Buffer
	if err := Write(&buf, "markdown", r); err != nil {
		t.Fatal(err)
	}
	md := buf.String()
	for _, want := range []string{"<!-- rewrap-report -->", "**Exposure score: 42/100**", "| critical | 1 |", "RSA-2048", `a\|b.gpg`, "quantum-vulnerable"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q:\n%s", want, md)
		}
	}
	if strings.Contains(md, "<script>") {
		t.Fatal("HTML not neutralized in markdown")
	}
	if FormatForPath("summary.md") != "markdown" {
		t.Fatal("FormatForPath md")
	}
}

func TestSARIFMisuseRules(t *testing.T) {
	res := &scan.Result{Source: "/repo", Findings: []scan.Finding{
		{Location: "/repo/a.go", Line: 7, Format: "Crypto misuse (Go)", Risk: algo.RiskCritical, Labels: map[string]string{"rule": "go-static-nonce"},
			Algorithms: []algo.Info{{Name: "AEAD nonce is fixed"}}},
	}}
	var buf bytes.Buffer
	if err := Write(&buf, "sarif", res); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"ruleId": "rewrap/go-static-nonce"`) || !strings.Contains(buf.String(), "AEAD nonce is fixed") {
		t.Fatalf("%s", buf.String())
	}
}

func TestReportsShowIncompleteEvidence(t *testing.T) {
	res := &scan.Result{Source: "s3://b", Summary: scan.Summary{Objects: 100, Errors: 100}}
	res.Finish()
	for _, f := range []string{"html", "csv", "json"} {
		var buf bytes.Buffer
		if err := Write(&buf, f, res); err != nil {
			t.Fatal(err)
		}
		if f == "html" && (!strings.Contains(buf.String(), "Not assessed") || strings.Contains(buf.String(), `class="big c-none">100<`)) {
			t.Fatalf("html report hides missing evidence")
		}
		if f == "json" && !strings.Contains(buf.String(), `"assessment": "none"`) {
			t.Fatalf("json: %s", buf.String())
		}
	}
	res = &scan.Result{Source: "/d", Summary: scan.Summary{Objects: 10, Errors: 2}}
	res.Finish()
	var buf bytes.Buffer
	Write(&buf, "html", res)
	if !strings.Contains(buf.String(), "Incomplete") || !strings.Contains(buf.String(), "2 of 10") {
		t.Fatal("html report hides partial evidence")
	}
}

// Every report says what holds the score down, so a low number never reads
// as a rendering bug.
func TestReportsExplainTheScore(t *testing.T) {
	r := sample()
	want := scan.ScoreReason(r.Summary)
	if want == "" {
		t.Fatal("sample has no score reason")
	}
	var h, m bytes.Buffer
	if err := HTML(&h, r); err != nil {
		t.Fatal(err)
	}
	if err := Markdown(&m, r); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.String(), want) {
		t.Errorf("HTML report lacks %q", want)
	}
	if !strings.Contains(m.String(), want) {
		t.Errorf("Markdown report lacks %q", want)
	}
}

// A scan that finds no cryptography is not evidence of protection: the HTML
// report says so instead of "0 of 0 protected objects", and no report claims
// that only file headers were read (databases, text files and archives are
// read further).
func TestReportsWithNoCryptography(t *testing.T) {
	r := &scan.Result{
		Tool: "rewrap", Version: "test", Source: "postgres://app@db/app", Score: 100, Secrecy: 10,
		Assessment: scan.AssessmentComplete,
		Summary:    scan.Summary{Objects: 3031, Bytes: 279859, ByRisk: map[string]int{}},
	}
	var h bytes.Buffer
	if err := HTML(&h, r); err != nil {
		t.Fatal(err)
	}
	html := h.String()
	if !strings.Contains(html, "No cryptography was found") || !strings.Contains(html, "does not mean the data is protected") {
		t.Fatal("HTML report does not explain an empty result")
	}
	if strings.Contains(html, "0 of 0 protected objects") {
		t.Fatal("HTML report still says 0 of 0 protected objects")
	}
	var md bytes.Buffer
	if err := Markdown(&md, r); err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"HTML": html, "Markdown": md.String()} {
		if strings.Contains(out, "file headers") || strings.Contains(out, "headers only") {
			t.Fatalf("%s report claims detection reads only headers", name)
		}
		if !strings.Contains(out, "nothing was decrypted or uploaded") {
			t.Fatalf("%s report lost its read-only statement", name)
		}
	}
}

// SCF-15: SARIF paths are relative to the git repository the scan root is
// in (code scanning matches them from the repository's root), with the
// root in originalUriBaseIds; a finding covering several lines gives one
// result per line.
func TestSARIFRepositoryRootAndLines(t *testing.T) {
	repo := t.TempDir()
	os.MkdirAll(filepath.Join(repo, ".git"), 0o755)
	os.MkdirAll(filepath.Join(repo, "svc", "src"), 0o755)
	src := filepath.Join(repo, "svc")
	r := &scan.Result{Source: src, Version: "t", Findings: []scan.Finding{
		{Location: filepath.Join(src, "src", "main.go"), Line: 3, Lines: []int{3, 9}, Format: scan.FormatCode, Risk: algo.RiskHigh,
			Algorithms: []algo.Info{algo.Classify("RSA"), algo.Classify("ECDH")}, Detail: "line 3: rsa.GenerateKey(…) → RSA; line 9: ecdh.P256(…) → ECDH"},
	}}
	var buf bytes.Buffer
	if err := SARIF(&buf, r); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Runs []struct {
			OriginalURIBaseIDs map[string]struct{ URI string } `json:"originalUriBaseIds"`
			Results            []struct {
				Message   struct{ Text string } `json:"message"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI       string `json:"uri"`
							URIBaseID string `json:"uriBaseId"`
						} `json:"artifactLocation"`
						Region struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	run := doc.Runs[0]
	if len(run.Results) != 2 {
		t.Fatalf("want a result per line, got %d", len(run.Results))
	}
	for i, want := range []int{3, 9} {
		pl := run.Results[i].Locations[0].PhysicalLocation
		if pl.ArtifactLocation.URI != "svc/src/main.go" || pl.ArtifactLocation.URIBaseID != "%SRCROOT%" || pl.Region.StartLine != want ||
			!strings.Contains(run.Results[i].Message.Text, fmt.Sprintf("line %d:", want)) {
			t.Errorf("result %d: %+v %q", i, pl, run.Results[i].Message.Text)
		}
	}
	if u := run.OriginalURIBaseIDs["%SRCROOT%"].URI; !strings.HasPrefix(u, "file://") || !strings.HasSuffix(u, "/") {
		t.Errorf("originalUriBaseIds: %q", u)
	}
	// No findings: results is [], as SARIF requires, not null.
	buf.Reset()
	SARIF(&buf, &scan.Result{Source: src})
	if !strings.Contains(buf.String(), `"results": []`) {
		t.Errorf("empty SARIF: %s", buf.String())
	}
}
