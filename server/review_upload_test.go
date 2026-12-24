// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/server/servertest"
)

// Review SRV-5: other spellings of an imported source are one source, so
// they cannot add sources without end and escape the limit on scans kept.
func TestImportSourceIsNormalized(t *testing.T) {
	db, key := servertest.DB(t)
	s, err := New(Config{DBPath: db, AuditKeyFile: key, AdminToken: admin, KeepScans: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, src := range []string{"/srv/payroll", "/srv/./payroll", "/srv//payroll", "/srv/x/../payroll", "/srv/payroll/.", "/./srv/payroll"} {
		if _, err := s.ImportScan("ci", sampleScan(src, algo.RiskHigh)); err != nil {
			t.Fatal(err)
		}
	}
	var sources, scans int
	s.DB().QueryRow(`SELECT COUNT(DISTINCT location), COUNT(*) FROM scans`).Scan(&sources, &scans)
	if sources != 1 || scans != 2 {
		t.Fatalf("%d sources and %d scans stored, want 1 and 2", sources, scans)
	}
	if _, err := s.ImportScan("ci", sampleScan("/a\x00b", algo.RiskHigh)); err == nil {
		t.Fatal("a source with NUL accepted")
	}
}

func TestNormalSource(t *testing.T) {
	for in, want := range map[string]string{
		"/srv/payroll": "/srv/payroll", "/srv/payroll/": "/srv/payroll/", "requirements.txt": "requirements.txt", ".": ".",
		"/srv/./payroll": "/srv/payroll", "/srv//payroll/": "/srv/payroll/", "/../../etc": "/etc", "./app": "app",
		"s3://bucket/a/../b": "s3://bucket/b", "s3://bucket//a": "s3://bucket/a", `C:\data\.\x`: `C:\data\x`,
		`\\server\share\..\x`: `\\server\x`, "github.com/org/repo": "github.com/org/repo",
	} {
		got := normalSource(in)
		if got != want {
			t.Errorf("normalSource(%q) = %q, want %q", in, got, want)
		}
		if got != "." && !cleanLocation(got) {
			t.Errorf("normalSource(%q) = %q is not normal", in, got)
		}
	}
}

// Review SRV-5: storing an upload takes several times its size in memory,
// so the bytes of uploads stored at once are bounded, not only their number.
func TestUploadBytesAreBounded(t *testing.T) {
	db, key := servertest.DB(t)
	s, err := New(Config{DBPath: db, AuditKeyFile: key, AdminToken: admin, UploadLimit: 4, UploadBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	defer func(d time.Duration) { uploadWait = d }(uploadWait)
	uploadWait = 100 * time.Millisecond
	// Another upload of 900 KB is being stored.
	if !s.upBytes.acquire(context.Background(), nil, 900<<10) {
		t.Fatal("budget")
	}
	hs := httptest.NewServer(s.Handler())
	defer hs.Close()
	srv := hs.URL
	body, _ := json.Marshal(sampleScan("/srv/a", algo.RiskHigh))
	pad := bytes.Repeat([]byte(" "), 300<<10) // 300 KB more: over the budget
	req, _ := http.NewRequest("POST", srv+"/api/v1/scans/import", bytes.NewReader(append(body, pad...)))
	req.Header.Set("Authorization", "Bearer "+admin)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 503 {
		t.Fatalf("an upload over the byte budget was stored at once: %d", resp.StatusCode)
	}
	// A small one still fits beside it.
	req, _ = http.NewRequest("POST", srv+"/api/v1/scans/import", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+admin)
	if resp, err = http.DefaultClient.Do(req); err != nil || resp.StatusCode != 201 {
		t.Fatalf("small upload: %v %v", resp.StatusCode, err)
	}
	resp.Body.Close()
	// Once the other upload is done, the large one goes through, and one
	// larger than the whole budget is stored alone.
	s.upBytes.release(900 << 10)
	big := append(append([]byte(nil), body...), bytes.Repeat([]byte(" "), 2<<20)...)
	req, _ = http.NewRequest("POST", srv+"/api/v1/scans/import", bytes.NewReader(big))
	req.Header.Set("Authorization", "Bearer "+admin)
	if resp, err = http.DefaultClient.Do(req); err != nil || resp.StatusCode != 201 {
		t.Fatalf("upload larger than the budget, alone: %v %v", resp.StatusCode, err)
	}
	resp.Body.Close()
}
