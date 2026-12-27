package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/pkg/libscan"
	"github.com/miteshpant/rewrap/pkg/scan"
)

func lib(name string, vulnerable bool, loc string) scan.Finding {
	return scan.Finding{Format: libscan.FormatLibrary, QuantumVulnerable: vulnerable, Location: loc,
		Labels: map[string]string{"library": name}}
}

func TestClassifyFindings(t *testing.T) {
	libs, st := ClassifyFindings([]scan.Finding{
		lib("OpenSSL 3.5.4", false, "img.tar!usr/lib/libcrypto.so.3"),
		lib("OpenSSL 3.5.4", false, "img.tar!usr/local/lib/libcrypto.so.3"),
		{Format: scan.FormatPrivateKey, QuantumVulnerable: true}, // not a library: ignored
	})
	if st != StatusReady || len(libs) != 1 || libs[0].Path != "usr/lib/libcrypto.so.3" {
		t.Fatalf("ready image: %s %+v", st, libs)
	}
	libs, st = ClassifyFindings([]scan.Finding{lib("OpenSSL 3.5.4", false, "a"), lib("OpenSSL 3.0.17", true, "b")})
	if st != StatusNotReady || len(libs) != 2 || libs[0].Library != "OpenSSL 3.0.17" {
		t.Fatalf("one old library makes the image not ready: %s %+v", st, libs)
	}
	// The same version once ready and once not (two builds): not ready.
	if _, st = ClassifyFindings([]scan.Finding{lib("Go 1.25.1", false, "a"), lib("Go 1.25.1", true, "b")}); st != StatusNotReady {
		t.Fatalf("conflicting copies: %s", st)
	}
	// A library outside the capability matrix counts neither way.
	gnutls := lib("GnuTLS 3.7.9", false, "c")
	gnutls.Labels["capability"] = "not in the capability matrix: post-quantum support unknown"
	if _, st = ClassifyFindings([]scan.Finding{gnutls}); st != StatusUnknown {
		t.Fatalf("only an unknown library: %s", st)
	}
	if _, st = ClassifyFindings([]scan.Finding{gnutls, lib("OpenSSL 3.5.4", false, "d")}); st != StatusReady {
		t.Fatalf("unknown plus ready: %s", st)
	}
	if _, st = ClassifyFindings([]scan.Finding{gnutls, lib("OpenSSL 3.0.2", true, "d")}); st != StatusNotReady {
		t.Fatalf("unknown plus not ready: %s", st)
	}
	if libs, st = ClassifyFindings(nil); st != StatusNone || libs != nil {
		t.Fatalf("no libraries: %s %+v", st, libs)
	}
}

func TestSummarize(t *testing.T) {
	rs := []Result{
		{Image: "a", Status: StatusReady, Libraries: []Library{{Library: "OpenSSL 3.5.4", Ready: true}}},
		{Image: "b", Status: StatusNotReady, Libraries: []Library{{Library: "OpenSSL 3.0.17"}, {Library: "OpenSSL 3.5.4", Ready: true}}},
		{Image: "c", Status: StatusNotReady, Libraries: []Library{{Library: "OpenSSL 3.0.17"}}},
		{Image: "d", Status: StatusNone},
		{Image: "e", Status: StatusError, Error: "pull failed"},
	}
	s := Summarize(rs)
	if s.Listed != 5 || s.Scanned != 4 || s.Errors != 1 || s.WithCrypto != 3 || s.Ready != 1 || s.NotReady != 2 || s.None != 1 {
		t.Fatalf("counts: %+v", s)
	}
	if s.PercentReady != 33.3 {
		t.Fatalf("percent of images with a library: %v", s.PercentReady)
	}
	if len(s.Libraries) != 2 || s.Libraries[0].Library != "OpenSSL 3.0.17" || s.Libraries[0].Images != 2 || s.Libraries[0].Ready {
		t.Fatalf("libraries, most common first: %+v", s.Libraries)
	}
}

func TestHubTop(t *testing.T) {
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	type rec struct {
		Name        string `json:"name"`
		PullCount   int64  `json:"pull_count"`
		LastUpdated string `json:"last_updated"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != userAgent {
			http.Error(w, "who are you", http.StatusForbidden)
			return
		}
		if r.URL.Query().Get("ordering") != "-pull_count" {
			http.Error(w, "unsorted request", http.StatusBadRequest)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/v2/namespaces/") {
			// The newer listing refuses: the older one is tried next.
			http.Error(w, `{"message":"forbidden"}`, http.StatusForbidden)
			return
		}
		// Only the first page: a next link must not be followed (Docker
		// Hub refuses later pages to anonymous clients).
		json.NewEncoder(w).Encode(map[string]any{
			"next": "http://" + r.Host + "/refused",
			"results": []rec{{"nginx", 5000, "2026-12-20T00:00:00Z"}, {"centos", 4000, "2023-01-01T00:00:00Z"},
				{"redis", 3000, "2026-12-01T00:00:00Z"}, {"busybox", 2000, ""}},
		})
	}))
	defer srv.Close()
	imgs, err := HubTop(context.Background(), srv.Client(), srv.URL, 2, now)
	if err != nil {
		t.Fatal(err)
	}
	// centos is left out (not updated in a year); the top 2 of the rest.
	if len(imgs) != 2 || imgs[0].Name != "nginx" || imgs[1].Name != "redis" || imgs[0].Set != SetLatest {
		t.Fatalf("top images: %+v", imgs)
	}
}

func TestHubTopRefusesUnsorted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The sort was ignored: names in alphabetical order.
		fmt.Fprint(w, `{"results":[{"name":"alpine","pull_count":10},{"name":"busybox","pull_count":900}]}`)
	}))
	defer srv.Close()
	_, err := HubTop(context.Background(), srv.Client(), srv.URL, 10, time.Now())
	if err == nil || !strings.Contains(err.Error(), "not sorted by pull count") {
		t.Fatalf("an unsorted listing must be refused: %v", err)
	}
}

func TestParseListAndCompare(t *testing.T) {
	imgs, err := ParseList(strings.NewReader("nginx\n# comment\n\nredis # cache\nnginx\ngrafana/grafana\n"), SetPinned)
	if err != nil || len(imgs) != 3 || imgs[1].Name != "redis" || imgs[2].Name != "grafana/grafana" || imgs[0].Set != SetPinned {
		t.Fatalf("list: %+v %v", imgs, err)
	}
	prev := &Snapshot{Date: time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC), Results: []Result{
		{Image: "a", Status: StatusNotReady}, {Image: "b", Status: StatusReady}, {Image: "c", Status: StatusError}}}
	cur := &Snapshot{Results: []Result{{Image: "a", Status: StatusReady}, {Image: "b", Status: StatusNotReady}, {Image: "c", Status: StatusReady}}}
	d := Compare(prev, cur)
	if d.Previous != "2026-12-19" || len(d.BecameReady) != 1 || d.BecameReady[0] != "a" || len(d.NoLonger) != 1 || d.NoLonger[0] != "b" {
		t.Fatalf("delta: %+v", d)
	}
}

func TestWriteSite(t *testing.T) {
	dir := t.TempDir()
	rs := []Result{
		{Image: "nginx", Set: SetLatest, Pulls: 12_000_000_000, Status: StatusReady, Libraries: []Library{{Library: "OpenSSL 3.5.4", Ready: true}}},
		{Image: "node:22", Set: SetPinned, Status: StatusNotReady, Libraries: []Library{{Library: "OpenSSL 3.0.17"}}},
		{Image: "<script>", Set: SetLatest, Pulls: 5, Status: StatusError, Error: "pull failed: <b>"},
	}
	s := NewSnapshot(time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC), "rewrap test", rs)
	if s.Sets[SetLatest].Ready != 1 || s.Sets[SetPinned].NotReady != 1 || s.Summary.WithCrypto != 2 {
		t.Fatalf("sets: %+v", s.Sets)
	}
	h := AppendHistory([]HistoryPoint{{Date: "2026-12-19", Latest: 90, Pinned: 10}}, s)
	if last := h[len(h)-1]; last.Latest != 100 || last.Pinned != 0 {
		t.Fatalf("history by set: %+v", last)
	}
	if err := WriteSite(dir, s, nil, h); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "index.html"))
	page := string(b)
	for _, want := range []string{"Latest tags", "Commonly pinned older tags", "12.0 billion", "OpenSSL 3.0.17", "pinned older", "<polyline points="} {
		if !strings.Contains(page, want) {
			t.Errorf("dashboard lacks %q", want)
		}
	}
	if !strings.Contains(page, "&lt;script&gt;") || !strings.Contains(page, "pull failed: &lt;b&gt;") {
		t.Error("image names and errors must be escaped")
	}
	for _, f := range []string{"latest.json", "history.json", "badge.json"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Error(err)
		}
	}
}

func TestHubTopReportsWhy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"message":"blocked by policy"}`, http.StatusForbidden)
	}))
	defer srv.Close()
	_, err := HubTop(context.Background(), srv.Client(), srv.URL, 10, time.Now())
	if err == nil || !strings.Contains(err.Error(), "403") || !strings.Contains(err.Error(), "blocked by policy") || !strings.Contains(err.Error(), "/v2/namespaces/library/repositories") {
		t.Fatalf("error should say which listing failed and why: %v", err)
	}
}
