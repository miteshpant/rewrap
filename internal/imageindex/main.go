// Command imageindex builds the Container Image Index: which of the most
// pulled official container images ship a cryptographic library that can
// negotiate post-quantum key exchange.
//
// It pulls each image with crane (no Docker daemon needed), reads it with
// Rewrap's library scanner, and writes a dashboard and JSON data:
//
//	go run ./internal/imageindex --hub 100 --list index/images.txt --out out
//
// Images are read, never run.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/miteshpant/rewrap"
	"github.com/miteshpant/rewrap/pkg/libscan"
)

func main() {
	if err := run(context.Background(), os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "imageindex:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("imageindex", flag.ContinueOnError)
	hub := fs.Int("hub", 0, "check Docker Hub's N most pulled official images")
	list := fs.String("list", "", "file of latest-tag image names, one per line (used alone, or if Docker Hub cannot be listed)")
	pinned := fs.String("pinned", "", "file of older image tags that people commonly pin, one per line")
	out := fs.String("out", "", "output directory for the dashboard and data")
	previous := fs.String("previous", "", "previous latest.json, to report changes")
	history := fs.String("history", "", "history.json to extend")
	work := fs.String("work", os.TempDir(), "directory for pulled images (each is deleted after it is read)")
	crane := fs.String("crane", "crane", "path to the crane command")
	platform := fs.String("platform", "linux/amd64", "image platform to pull")
	timeout := fs.Duration("timeout", 10*time.Minute, "time allowed to pull and read one image")
	mirror := fs.String("mirror", "mirror.gcr.io", "Docker Hub mirror tried first for official images, to stay under Docker Hub's pull limits (empty: none)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" || (*hub == 0 && *list == "" && *pinned == "") {
		return errors.New("needs --out and --hub, --list or --pinned")
	}
	readList := func(path, set string) ([]Image, error) {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return ParseList(f, set)
	}

	var images []Image
	if *hub > 0 {
		hc := &http.Client{Timeout: 30 * time.Second}
		var err error
		images, err = HubTop(ctx, hc, "https://hub.docker.com", *hub, time.Now())
		if err != nil {
			fmt.Fprintln(os.Stderr, "Docker Hub list unavailable:", err)
		}
	}
	if len(images) == 0 && *list != "" {
		var err error
		if images, err = readList(*list, SetLatest); err != nil {
			return err
		}
	}
	if *pinned != "" {
		more, err := readList(*pinned, SetPinned)
		if err != nil {
			return err
		}
		images = append(images, more...)
	}
	if len(images) == 0 {
		return errors.New("no images to check")
	}

	fmt.Fprintf(os.Stderr, "Checking %d images...\n", len(images))
	var results []Result
	for i, img := range images {
		r := check(ctx, img, *crane, *platform, *mirror, *work, *timeout)
		fmt.Fprintf(os.Stderr, "[%d/%d] %s: %s %s\n", i+1, len(images), img.Name, r.Status, r.Error)
		results = append(results, r)
	}
	snap := NewSnapshot(time.Now().UTC(), "rewrap "+rewrap.Version, results)

	prev, err := Load(*previous)
	if err != nil {
		return err
	}
	var h []HistoryPoint
	if *history != "" {
		if h, err = LoadHistory(*history); err != nil {
			return err
		}
	}
	h = AppendHistory(h, snap)
	if err := WriteSite(*out, snap, Compare(prev, snap), h); err != nil {
		return err
	}
	s := snap.Summary
	for _, set := range []string{SetLatest, SetPinned} {
		if v, ok := snap.Sets[set]; ok {
			fmt.Fprintf(os.Stderr, "%s tags: %d of %d images with a crypto library are post-quantum ready (%.1f%%)\n", set, v.Ready, v.WithCrypto, v.PercentReady)
		}
	}
	fmt.Fprintf(os.Stderr, "%d images have no recognized library, %d only libraries of unknown support; %d could not be read. Dashboard: %s\n",
		s.None, s.Unknown, s.Errors, filepath.Join(*out, "index.html"))
	return nil
}

// check pulls one image, reads it and deletes it. Official images are
// pulled from the mirror first, then from Docker Hub.
func check(ctx context.Context, img Image, crane, platform, mirror, work string, timeout time.Duration) Result {
	r := Result{Image: img.Name, Pulls: img.Pulls, Set: img.Set}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tar := filepath.Join(work, "imageindex-"+strings.NewReplacer("/", "_", ":", "_").Replace(img.Name)+".tar")
	defer os.Remove(tar)
	ref := img.Name
	if !strings.Contains(ref, ":") && !strings.Contains(ref, "@") {
		ref += ":latest"
	}
	var refs []string
	if mirror != "" && !strings.Contains(img.Name, "/") {
		refs = append(refs, mirror+"/library/"+ref)
	}
	refs = append(refs, ref)
	var pullErr string
	for _, ref := range refs {
		b, err := exec.CommandContext(ctx, crane, "pull", "--platform", platform, "--format=tarball", ref, tar).CombinedOutput()
		if err == nil {
			pullErr = ""
			break
		}
		pullErr = "pull failed: " + firstLine(string(b), err)
	}
	if pullErr != "" {
		r.Status, r.Error = StatusError, pullErr
		return r
	}
	res, err := libscan.Scan(ctx, tar, libscan.Options{})
	if err != nil {
		r.Status, r.Error = StatusError, "read failed: "+firstLine("", err)
		return r
	}
	r.Libraries, r.Status = ClassifyFindings(res.Findings)
	return r
}

func firstLine(out string, err error) string {
	s := strings.TrimSpace(out)
	if s == "" {
		s = err.Error()
	}
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}

// Delta lists images whose readiness changed since the previous run.
type Delta struct {
	Previous    string   `json:"previous,omitempty"`
	BecameReady []string `json:"became_ready"`
	NoLonger    []string `json:"no_longer_ready"`
}

// Compare reports what changed between two snapshots.
func Compare(prev, cur *Snapshot) *Delta {
	d := &Delta{}
	if prev == nil {
		return d
	}
	d.Previous = prev.Date.Format("2006-01-02")
	was := map[string]string{}
	for _, r := range prev.Results {
		was[r.Image] = r.Status
	}
	for _, r := range cur.Results {
		p, ok := was[r.Image]
		if !ok || p == StatusError || r.Status == StatusError {
			continue
		}
		if r.Status == StatusReady && p == StatusNotReady {
			d.BecameReady = append(d.BecameReady, r.Image)
		}
		if r.Status == StatusNotReady && p == StatusReady {
			d.NoLonger = append(d.NoLonger, r.Image)
		}
	}
	return d
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}
