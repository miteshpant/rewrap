package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/libscan"
	"github.com/miteshpant/rewrap/pkg/scan"
)

// Image is one container image to check.
type Image struct {
	Name  string `json:"name"`            // "nginx", or "grafana/grafana"
	Pulls int64  `json:"pulls,omitempty"` // Docker Hub pull count when listed from the Hub
	Set   string `json:"set,omitempty"`   // SetLatest or SetPinned
}

// The two sets of images: each popular image's latest tag, and older tags
// that people commonly pin.
const (
	SetLatest = "latest"
	SetPinned = "pinned"
)

// Library is one cryptographic library found in an image.
type Library struct {
	Library    string `json:"library"`           // "OpenSSL 3.0.17"
	Ready      bool   `json:"ready"`             // offers post-quantum key exchange
	Unknown    bool   `json:"unknown,omitempty"` // not in Rewrap's capability matrix: support unknown
	Capability string `json:"capability,omitempty"`
	Path       string `json:"path"` // first place it was found
}

// Status values for an image.
const (
	StatusReady    = "ready"     // every crypto library found offers post-quantum TLS
	StatusNotReady = "not-ready" // at least one does not
	StatusUnknown  = "unknown"   // only libraries whose post-quantum support is unknown
	StatusNone     = "none"      // no crypto library found
	StatusError    = "error"     // could not be pulled or read
)

// Result is the outcome for one image.
type Result struct {
	Image     string    `json:"image"`
	Pulls     int64     `json:"pulls,omitempty"`
	Set       string    `json:"set,omitempty"`
	Status    string    `json:"status"`
	Libraries []Library `json:"libraries,omitempty"`
	Error     string    `json:"error,omitempty"`
}

// LibraryCount is how many images carry one library version.
type LibraryCount struct {
	Library string `json:"library"`
	Ready   bool   `json:"ready"`
	Unknown bool   `json:"unknown,omitempty"`
	Images  int    `json:"images"`
}

// Summary aggregates a snapshot.
type Summary struct {
	Listed       int            `json:"listed"`
	Scanned      int            `json:"scanned"` // pulled and read
	Errors       int            `json:"errors"`
	WithCrypto   int            `json:"with_crypto"`
	Ready        int            `json:"ready"`
	NotReady     int            `json:"not_ready"`
	Unknown      int            `json:"unknown"`
	None         int            `json:"none"`
	PercentReady float64        `json:"percent_ready"` // of images with a crypto library
	Libraries    []LibraryCount `json:"libraries"`
}

// Snapshot is one run.
type Snapshot struct {
	Date    time.Time          `json:"date"`
	Tool    string             `json:"tool"`
	Summary Summary            `json:"summary"` // every image
	Sets    map[string]Summary `json:"sets"`    // by set: latest, pinned
	Results []Result           `json:"results"`
}

// NewSnapshot summarizes results overall and by set.
func NewSnapshot(date time.Time, tool string, rs []Result) *Snapshot {
	s := &Snapshot{Date: date, Tool: tool, Results: rs, Summary: Summarize(rs), Sets: map[string]Summary{}}
	by := map[string][]Result{}
	for _, r := range rs {
		by[r.Set] = append(by[r.Set], r)
	}
	for k, v := range by {
		if k != "" {
			s.Sets[k] = Summarize(v)
		}
	}
	return s
}

// HistoryPoint is one dated percentage, for the trend.
type HistoryPoint struct {
	Date         string  `json:"date"`
	PercentReady float64 `json:"percent_ready"` // every image
	WithCrypto   int     `json:"with_crypto"`
	Latest       float64 `json:"latest_percent_ready"`
	Pinned       float64 `json:"pinned_percent_ready"`
}

// ClassifyFindings turns a libscan result into the image's libraries and
// status. Each library version is listed once. An image is not ready if
// any library found lacks post-quantum key exchange, ready if at least one
// has it and none lacks it, and unknown if every library found is one whose
// support Rewrap's capability matrix does not cover.
func ClassifyFindings(fs []scan.Finding) ([]Library, string) {
	seen := map[string]int{}
	var libs []Library
	for _, f := range fs {
		if f.Format != libscan.FormatLibrary {
			continue
		}
		name := f.Labels["library"]
		if name == "" && len(f.Algorithms) > 0 {
			name = f.Algorithms[0].Name
		}
		if name == "" {
			continue
		}
		unknown := strings.Contains(f.Labels["capability"], "unknown")
		ready := !f.QuantumVulnerable && !unknown
		path := f.Location
		if i := strings.Index(path, "!"); i >= 0 {
			path = path[i+1:]
		}
		if i, ok := seen[name]; ok {
			// The same version found twice: not ready if either copy is not.
			libs[i].Ready = libs[i].Ready && ready
			libs[i].Unknown = libs[i].Unknown && unknown
			continue
		}
		seen[name] = len(libs)
		libs = append(libs, Library{Library: name, Ready: ready, Unknown: unknown, Capability: f.Labels["capability"], Path: path})
	}
	sort.SliceStable(libs, func(i, j int) bool { return libs[i].Library < libs[j].Library })
	if len(libs) == 0 {
		return nil, StatusNone
	}
	anyReady := false
	for _, l := range libs {
		if !l.Ready && !l.Unknown {
			return libs, StatusNotReady
		}
		anyReady = anyReady || l.Ready
	}
	if !anyReady {
		return libs, StatusUnknown
	}
	return libs, StatusReady
}

func pct(n, d int) float64 {
	if d == 0 {
		return 0
	}
	return float64(int(float64(n)*1000/float64(d)+0.5)) / 10
}

// Summarize aggregates results.
func Summarize(rs []Result) Summary {
	s := Summary{Listed: len(rs)}
	count := map[string]*LibraryCount{}
	for _, r := range rs {
		switch r.Status {
		case StatusError:
			s.Errors++
			continue
		case StatusReady:
			s.Ready++
		case StatusNotReady:
			s.NotReady++
		case StatusUnknown:
			s.Unknown++
		case StatusNone:
			s.None++
		}
		s.Scanned++
		for _, l := range r.Libraries {
			c := count[l.Library]
			if c == nil {
				c = &LibraryCount{Library: l.Library, Ready: l.Ready, Unknown: l.Unknown}
				count[l.Library] = c
			}
			c.Ready = c.Ready && l.Ready
			c.Images++
		}
	}
	s.WithCrypto = s.Ready + s.NotReady
	s.PercentReady = pct(s.Ready, s.WithCrypto)
	for _, c := range count {
		s.Libraries = append(s.Libraries, *c)
	}
	sort.Slice(s.Libraries, func(i, j int) bool {
		a, b := s.Libraries[i], s.Libraries[j]
		if a.Images != b.Images {
			return a.Images > b.Images
		}
		return a.Library < b.Library
	})
	return s
}

// AppendHistory adds (or replaces) the point for the snapshot's date.
func AppendHistory(h []HistoryPoint, s *Snapshot) []HistoryPoint {
	day := s.Date.Format("2006-01-02")
	var out []HistoryPoint
	for _, p := range h {
		if p.Date != day {
			out = append(out, p)
		}
	}
	out = append(out, HistoryPoint{Date: day, PercentReady: s.Summary.PercentReady, WithCrypto: s.Summary.WithCrypto,
		Latest: s.Sets[SetLatest].PercentReady, Pinned: s.Sets[SetPinned].PercentReady})
	sort.Slice(out, func(i, j int) bool { return out[i].Date < out[j].Date })
	return out
}

// ParseList reads image names, one per line, into a set; blank lines,
// comments and duplicates are skipped.
func ParseList(r io.Reader, set string) ([]Image, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	var out []Image
	seen := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if i := strings.Index(l, "#"); i >= 0 {
			l = strings.TrimSpace(l[:i])
		}
		if l == "" || seen[l] {
			continue
		}
		seen[l] = true
		out = append(out, Image{Name: l, Set: set})
	}
	return out, nil
}

type hubPage struct {
	Next    string `json:"next"`
	Results []struct {
		Name        string `json:"name"`
		PullCount   int64  `json:"pull_count"`
		LastUpdated string `json:"last_updated"`
	} `json:"results"`
}

// userAgent names the index to Docker Hub, which refuses some requests
// that do not say who is asking.
const userAgent = "rewrap-image-index/1 (+https://github.com/miteshpant/rewrap)"

// hubPaths are Docker Hub's listings of official images, most pulled
// first, newest API first. Docker Hub lets anonymous clients read only the
// first page ("pagination offset too large for anonymous requests"), so the
// listing is asked for sorted by pull count and only that page is read:
// at most the 100 most pulled.
var hubPaths = []string{
	"/v2/namespaces/library/repositories?page_size=100&ordering=-pull_count",
	"/v2/repositories/library/?page_size=100&ordering=-pull_count",
}

// HubTop lists Docker Hub's most pulled official images, most pulled first,
// leaving out images not updated in the past year (deprecated ones keep
// their old pull counts). It tries each of Docker Hub's listings in turn
// and reports why the last one failed.
func HubTop(ctx context.Context, client *http.Client, base string, n int, now time.Time) ([]Image, error) {
	var errs []string
	for _, path := range hubPaths {
		all, err := hubList(ctx, client, base+path, now)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		if n > 0 && len(all) > n {
			all = all[:n]
		}
		return all, nil
	}
	return nil, fmt.Errorf("docker hub: %s", strings.Join(errs, "; "))
}

// hubList reads the first page of a listing. The page must come sorted by
// pull count: one that does not (the sort was ignored) would be a list of
// the first images by name, not the most pulled, so it is refused.
func hubList(ctx context.Context, client *http.Client, url string, now time.Time) ([]Image, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	resp.Body.Close()
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		snippet := strings.Join(strings.Fields(string(body)), " ")
		if len(snippet) > 160 {
			snippet = snippet[:160]
		}
		return nil, fmt.Errorf("%s: %s %s", req.URL.Path, resp.Status, snippet)
	}
	var p hubPage
	if err := json.Unmarshal(body, &p); err != nil {
		return nil, fmt.Errorf("%s: %v", req.URL.Path, err)
	}
	var all []Image
	for i, r := range p.Results {
		if i > 0 && r.PullCount > p.Results[i-1].PullCount {
			return nil, fmt.Errorf("%s: not sorted by pull count", req.URL.Path)
		}
		if t, err := time.Parse(time.RFC3339, r.LastUpdated); err == nil && now.Sub(t) > 365*24*time.Hour {
			continue
		}
		all = append(all, Image{Name: r.Name, Pulls: r.PullCount, Set: SetLatest})
	}
	if len(all) == 0 {
		return nil, fmt.Errorf("%s: no images listed", req.URL.Path)
	}
	return all, nil
}

// Load reads a snapshot (missing file = nil, no error).
func Load(path string) (*Snapshot, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s Snapshot
	return &s, json.Unmarshal(b, &s)
}

// LoadHistory reads history.json (missing file = empty history).
func LoadHistory(path string) ([]HistoryPoint, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var h []HistoryPoint
	return h, json.Unmarshal(b, &h)
}
