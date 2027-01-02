// SPDX-License-Identifier: FSL-1.1-ALv2

// Package rehearsal runs a crypto-agility drill for real, in staging, and
// changes nothing that is in use. Where the tabletop drill estimates, a
// rehearsal tries:
//
//   - network endpoints get a handshake that offers only what the scenario
//     leaves (post-quantum key exchange only, for the quantum scenarios):
//     would this endpoint still work if the other algorithms were switched
//     off? The endpoint is not reconfigured.
//   - stored data is copied into a sandbox, migrated there with the real
//     migration (which decrypts every new file again and compares it),
//     timed, and deleted. The originals are hashed before and after, to
//     show they were not touched.
//
// Only places that match the staging patterns given are exercised; every
// other affected finding is reported as outside staging. Work a rehearsal
// cannot try by itself (certificates from your CA, code, libraries,
// suppliers, hardware) is reported as not rehearsed, with why.
package rehearsal

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/agility"
	"github.com/miteshpant/rewrap/pkg/migrate"
	"github.com/miteshpant/rewrap/pkg/netscan"
	"github.com/miteshpant/rewrap/pkg/plan"
	"github.com/miteshpant/rewrap/pkg/scan"
)

// Outcomes.
const (
	Pass           = "pass"            // it works the new way
	Break          = "break"           // it fails the new way
	Unreachable    = "unreachable"     // the endpoint did not answer at all
	Skipped        = "skipped"         // tried, but not applicable (no key for this file, for example)
	NotRehearsed   = "not-rehearsed"   // a rehearsal cannot try this kind of work by itself
	OutsideStaging = "outside-staging" // affected, but not in the staging patterns
)

// Outcomes lists them in report order.
var Outcomes = []string{Pass, Break, Unreachable, Skipped, NotRehearsed, OutsideStaging}

// Result is one affected finding's rehearsal.
type Result struct {
	Location string       `json:"location"`
	System   string       `json:"system,omitempty"`
	Path     agility.Path `json:"path"`
	Outcome  string       `json:"outcome"`
	Detail   string       `json:"detail,omitempty"`
	Millis   int64        `json:"millis,omitempty"`
	Bytes    int64        `json:"bytes,omitempty"`
}

// Report is a rehearsal's result.
type Report struct {
	Scenario   string         `json:"scenario"`
	Staging    []string       `json:"staging"`
	Offer      string         `json:"offer,omitempty"` // the handshake network endpoints got
	Started    time.Time      `json:"started"`
	Finished   time.Time      `json:"finished"`
	Counts     map[string]int `json:"counts"`
	Results    []Result       `json:"results"`
	DataFiles  int            `json:"data_files"`
	DataBytes  int64          `json:"data_bytes"`
	DataMillis int64          `json:"data_millis"`
	// OriginalsUnchanged is true when every staging file copied into the
	// sandbox had the same hash after the rehearsal as before.
	OriginalsUnchanged bool `json:"originals_unchanged"`
	SandboxRemoved     bool `json:"sandbox_removed"`
	// TabletopScore is the drill's estimate; LiveScore the share of the
	// rehearsed findings (pass or break) that passed.
	TabletopScore int `json:"tabletop_score"`
	LiveScore     int `json:"live_score"`
}

// Migrator migrates every file in dir to the target policy and returns
// the migration report. The command line passes its own migrate command,
// with the keys and policy given to it.
type Migrator func(ctx context.Context, dir string) (*migrate.Report, error)

// Options configure a rehearsal.
type Options struct {
	// Staging patterns, as in the planning file (prefix, glob, host:NAME,
	// bucket:NAME). Required: nothing outside them is touched.
	Staging []string
	Migrate Migrator // nil: stored data is not rehearsed
	// Sandbox is the parent folder for the sandbox (default: the system's
	// temporary folder).
	Sandbox string
	Now     func() time.Time
}

// OfferFor returns the handshake a scenario implies for network endpoints,
// or "" when the scenario does not say.
func OfferFor(scenario string) string {
	switch scenario {
	case "quantum", "federal-2030", "nist-2027":
		return netscan.OfferPostQuantumOnly
	case "lattice":
		return netscan.OfferClassicalOnly
	case "legacy":
		return netscan.OfferModernOnly
	}
	return ""
}

// ValidateStaging refuses staging patterns so broad they cover everything.
func ValidateStaging(patterns []string) error {
	if len(patterns) == 0 {
		return errors.New("give at least one --staging pattern: a rehearsal exercises staging only")
	}
	for _, p := range patterns {
		t := strings.TrimSpace(p)
		switch t {
		case "", "/", "*", "**", "./", ".", "host:*", "bucket:*":
			return fmt.Errorf("staging pattern %q would cover everything: name the staging folders, hosts or buckets", p)
		}
	}
	return nil
}

func inStaging(patterns []string, loc, host string) bool {
	for _, p := range patterns {
		if plan.MatchPattern(p, loc, host) {
			return true
		}
	}
	return false
}

var notRehearsedWhy = map[agility.Path]string{
	agility.Reissue:   "reissuing needs your CA: try it with rewrap cert renew against a test CA (ACME)",
	agility.Library:   "upgrade the library in a staging image, then rescan",
	agility.Code:      "needs a code change: rescan the branch that makes it",
	agility.Vendor:    "the supplier's product: ask them for a build to test",
	agility.Hardware:  "needs new hardware or firmware",
	agility.Unknown:   "nobody knows yet how to change it",
	agility.Config:    "not a TLS endpoint this rehearsal can reach",
	agility.Reencrypt: "not a local file",
}

// Run rehearses a drill. rep must come from agility.Run with Annotate set,
// so it holds the affected findings.
func Run(ctx context.Context, rep *agility.Report, o Options) (*Report, error) {
	if err := ValidateStaging(o.Staging); err != nil {
		return nil, err
	}
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	out := &Report{Scenario: rep.Scenario.ID, Staging: o.Staging, Offer: OfferFor(rep.Scenario.ID), Started: now().UTC(),
		Counts: map[string]int{}, TabletopScore: rep.Score, OriginalsUnchanged: true}
	type dataFile struct {
		idx  int
		path string
		sum  [32]byte
		size int64
	}
	var data []dataFile
	for _, res := range rep.Annotated {
		for _, f := range res.Findings {
			path, _ := agility.ParsePath(f.Labels["drill:switch_path"])
			r := Result{Location: f.Location, System: f.Labels["drill:system"], Path: path}
			switch {
			case !inStaging(o.Staging, f.Location, res.Host):
				r.Outcome = OutsideStaging
			case path == agility.Config && strings.HasPrefix(f.Location, "tls://") && out.Offer != "":
				r = probe(ctx, r, f, out.Offer)
			case path == agility.Reencrypt && isLocalFile(f.Location) && o.Migrate != nil:
				sum, size, err := hashFile(f.Location)
				if err != nil {
					r.Outcome, r.Detail = Skipped, "cannot read it: "+err.Error()
					break
				}
				data = append(data, dataFile{idx: len(out.Results), path: f.Location, sum: sum, size: size})
				r.Outcome = Skipped // until the sandbox says otherwise
			default:
				r.Outcome, r.Detail = NotRehearsed, notRehearsedWhy[path]
				if path == agility.Reissue && !strings.Contains(strings.ToLower(f.Format), "certificate") {
					r.Detail = "new keys must be made and deployed where they are used: a rehearsal cannot reach those places"
				}
				if path == agility.Reencrypt && o.Migrate == nil {
					r.Detail = "no keys given: pass the keys the migration needs (--keyring, --pgp-key, ...)"
				}
			}
			out.Results = append(out.Results, r)
		}
	}
	if len(data) > 0 {
		sandbox, err := os.MkdirTemp(o.Sandbox, "rewrap-rehearsal-")
		if err != nil {
			return nil, err
		}
		byCopy := map[string]int{}
		sizes := map[int]int64{}
		for i, d := range data {
			sizes[d.idx] = d.size
			dst := filepath.Join(sandbox, fmt.Sprintf("%04d", i), filepath.Base(d.path))
			if err := copyFile(d.path, dst); err != nil {
				out.Results[d.idx].Outcome, out.Results[d.idx].Detail = Skipped, "cannot copy it into the sandbox: "+err.Error()
				continue
			}
			byCopy[dst] = d.idx
			out.DataFiles++
			out.DataBytes += d.size
		}
		start := time.Now()
		mr, err := o.Migrate(ctx, sandbox)
		out.DataMillis = time.Since(start).Milliseconds()
		if err != nil && mr == nil {
			for _, i := range byCopy {
				out.Results[i].Outcome, out.Results[i].Detail = Break, "the migration failed: "+err.Error()
			}
		}
		if mr != nil {
			for _, it := range mr.Items {
				i, ok := byCopy[sandboxPath(sandbox, it)]
				if !ok {
					continue
				}
				r := &out.Results[i]
				switch it.Status {
				case migrate.StatusDone:
					r.Outcome, r.Detail = Pass, "migrated in the sandbox and verified: "+it.Action
				case migrate.StatusFailed:
					r.Outcome, r.Detail = Break, it.Reason
				default:
					r.Outcome, r.Detail = Skipped, it.Reason
				}
				r.Bytes = sizes[i]
			}
		}
		// Prove the originals were not touched, then remove the sandbox.
		for _, d := range data {
			if sum, _, err := hashFile(d.path); err != nil || sum != d.sum {
				out.OriginalsUnchanged = false
			}
		}
		out.SandboxRemoved = os.RemoveAll(sandbox) == nil
	}
	for _, r := range out.Results {
		out.Counts[r.Outcome]++
	}
	if tried := out.Counts[Pass] + out.Counts[Break] + out.Counts[Unreachable]; tried > 0 {
		out.LiveScore = out.Counts[Pass] * 100 / tried
	}
	sort.SliceStable(out.Results, func(i, j int) bool {
		return outcomeRank(out.Results[i].Outcome) < outcomeRank(out.Results[j].Outcome)
	})
	out.Finished = now().UTC()
	return out, nil
}

func outcomeRank(o string) int {
	for i, x := range Outcomes {
		if x == o {
			return i
		}
	}
	return len(Outcomes)
}

func probe(ctx context.Context, r Result, f scan.Finding, offer string) Result {
	t, err := netscan.ParseTarget(f.Location)
	if err != nil {
		r.Outcome, r.Detail = NotRehearsed, err.Error()
		return r
	}
	a, err := netscan.Rehearse(ctx, t, offer)
	if err != nil {
		r.Outcome, r.Detail = NotRehearsed, err.Error()
		return r
	}
	r.Millis = a.Millis
	switch {
	case a.OK:
		r.Outcome, r.Detail = Pass, fmt.Sprintf("handshake with %s only: the server chose %s", offer, a.Group)
	case a.ClientHelloBytes == 0:
		r.Outcome, r.Detail = Unreachable, a.Error
	default:
		r.Outcome, r.Detail = Break, fmt.Sprintf("handshake with %s only failed: %s", offer, a.Error)
	}
	return r
}

func isLocalFile(loc string) bool {
	if strings.Contains(loc, "://") {
		return false
	}
	fi, err := os.Lstat(loc)
	return err == nil && fi.Mode().IsRegular()
}

func hashFile(p string) ([32]byte, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return [32]byte{}, 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, n, err
}

func copyFile(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// sandboxPath returns the sandbox file a migration item is about: its
// location, or its key under the sandbox.
func sandboxPath(sandbox string, it migrate.Item) string {
	if it.Location != "" && !strings.Contains(it.Location, "://") {
		if filepath.IsAbs(it.Location) {
			return it.Location
		}
		return filepath.Join(sandbox, it.Location)
	}
	return filepath.Join(sandbox, filepath.FromSlash(it.Key))
}
