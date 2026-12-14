// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"crypto/sha256"
	"encoding/hex"
	"iter"
	"runtime"
	"sync"
	"time"

	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/server/api"
)

// Latest is the newest scan of every (agent, location). Its results are
// read from the database one at a time, so views over millions of findings
// never hold them all in memory.
type Latest struct {
	Sources []api.ScanSummary
	// Version changes whenever any source's newest scan does.
	Version string
	ids     []string
	s       *Server
	// Err is the first error met while reading results.
	Err error
}

// Latest returns the newest scan of every source.
func (s *Server) Latest() (*Latest, error) {
	sums, ids, err := s.latestScans()
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	for _, id := range ids {
		h.Write([]byte(id + "\n"))
	}
	return &Latest{Sources: sums, ids: ids, s: s, Version: hex.EncodeToString(h.Sum(nil))[:16]}, nil
}

// Results yields each source's newest scan, in order. A few are read and
// decoded ahead in parallel (half the CPUs), so at most that many are in
// memory at once. The caller must not keep them. A read error stops the
// sequence and is kept in Err.
func (l *Latest) Results() iter.Seq[*scan.Result] {
	return func(yield func(*scan.Result) bool) {
		type loaded struct {
			r   *scan.Result
			err error
		}
		ahead := max(1, runtime.GOMAXPROCS(0)/2)
		slots := make([]chan loaded, len(l.ids))
		for i := range slots {
			slots[i] = make(chan loaded, 1)
		}
		turn := make(chan struct{}, ahead)
		stop := make(chan struct{})
		defer close(stop)
		go func() {
			for i, id := range l.ids {
				select {
				case turn <- struct{}{}:
				case <-stop:
					return
				}
				go func() {
					r, err := l.s.loadScan(id)
					slots[i] <- loaded{r, err}
				}()
			}
		}()
		for i := range l.ids {
			x := <-slots[i]
			<-turn
			if x.err != nil {
				if l.Err == nil {
					l.Err = x.err
				}
				return
			}
			if !yield(x.r) {
				return
			}
		}
	}
}

// LatestResults returns the newest scan of every source, all decoded at
// once. Prefer Latest().Results() for anything that can grow large.
func (s *Server) LatestResults() ([]*scan.Result, []api.ScanSummary, error) {
	l, err := s.Latest()
	if err != nil {
		return nil, nil, err
	}
	var out []*scan.Result
	for r := range l.Results() {
		out = append(out, r)
	}
	return out, l.Sources, l.Err
}

// Heavy runs f when fewer than the configured number of heavy computations
// (views that read every finding) are running, so a few people opening the
// migration plan at once cannot exhaust the server's memory or CPU.
func (s *Server) Heavy(f func()) {
	s.heavy <- struct{}{}
	defer func() { <-s.heavy }()
	f()
}

// analysis is one cached heavy view.
type analysis struct {
	mu      sync.Mutex
	key     string
	val     any
	at      time.Time     // when the cached value was computed
	took    time.Duration // how long it took
	running chan struct{} // closed when the computation in progress ends
	err     error
	base    string                     // the caller's key, without the inventory version
	compute func(*Latest) (any, error) // the last caller's computation, for refreshes
}

// refreshDelay is how long after a scan arrives slow views are refreshed,
// so a burst of uploads causes one refresh, not one per upload.
const refreshDelay = 10 * time.Second

// OnRefresh registers work that keeps a view fresh (an extension computing
// its migration plan, for example). It runs in the background shortly after
// the server starts and after new scans arrive, so the first person to
// open a view after a restart does not wait for it to be computed.
func (s *Server) OnRefresh(f func()) {
	s.analysisMu.Lock()
	s.warmers = append(s.warmers, f)
	s.analysisMu.Unlock()
}

// scheduleRefresh recomputes slow cached views in the background shortly
// after the inventory changes, so people rarely wait for them.
func (s *Server) scheduleRefresh() {
	if !s.refreshPending.CompareAndSwap(false, true) {
		return
	}
	time.AfterFunc(refreshDelay, func() {
		s.refreshPending.Store(false)
		if s.closed.Load() {
			return
		}
		l, err := s.Latest()
		if err != nil {
			return
		}
		s.analysisMu.Lock()
		as := make([]*analysis, 0, len(s.analyses))
		for _, a := range s.analyses {
			as = append(as, a)
		}
		warmers := append([]func(){}, s.warmers...)
		s.analysisMu.Unlock()
		for _, w := range warmers {
			go w()
		}
		for _, a := range as {
			a.mu.Lock()
			full := a.base + "\x00" + l.Version
			if a.val != nil && a.took > quick && a.running == nil && a.key != full && a.compute != nil {
				s.startAnalysis(a, full, l, a.compute)
			}
			a.mu.Unlock()
		}
	})
}

// quick is how long a view may take to compute and still always be served
// fresh: only slower ones are served from the cache while recomputed.
const quick = 2 * time.Second

// Analyze returns compute's value for the current inventory and the time it
// was computed. Values are cached under name; key must change whenever
// anything else compute depends on does (configuration, the date). When
// the inventory changes, a view that took longer than a couple of seconds
// is served from the cache, if it is younger than AnalysisMaxStale, while
// a fresh one is computed in the background; quick views are recomputed at
// once. stale reports a cached value served that way.
func (s *Server) Analyze(name, key string, compute func(*Latest) (any, error)) (val any, at time.Time, stale bool, err error) {
	l, err := s.Latest()
	if err != nil {
		return nil, time.Time{}, false, err
	}
	full := key + "\x00" + l.Version
	s.analysisMu.Lock()
	a := s.analyses[name]
	if a == nil {
		a = &analysis{}
		s.analyses[name] = a
	}
	s.analysisMu.Unlock()

	a.mu.Lock()
	a.base, a.compute = key, compute
	if a.key == full && a.err == nil && a.val != nil {
		v, at := a.val, a.at
		a.mu.Unlock()
		return v, at, false, nil
	}
	if a.val != nil && a.took > quick && time.Since(a.at) < s.cfg.AnalysisMaxStale {
		if a.running == nil {
			s.startAnalysis(a, full, l, compute)
		}
		v, at := a.val, a.at
		a.mu.Unlock()
		return v, at, true, nil
	}
	if a.running == nil {
		s.startAnalysis(a, full, l, compute)
	}
	wait := a.running
	a.mu.Unlock()
	<-wait

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.err != nil {
		return nil, time.Time{}, false, a.err
	}
	return a.val, a.at, a.key != full, nil
}

// startAnalysis computes a value in the background; a.mu is held.
func (s *Server) startAnalysis(a *analysis, key string, l *Latest, compute func(*Latest) (any, error)) {
	done := make(chan struct{})
	a.running = done
	go func() {
		var v any
		var err error
		start := time.Now()
		s.Heavy(func() {
			v, err = compute(l)
			if err == nil && l.Err != nil {
				err = l.Err
			}
		})
		took := time.Since(start)
		a.mu.Lock()
		if err != nil {
			a.err = err
			s.log.Warn("analysis failed", "err", err)
		} else {
			a.key, a.val, a.at, a.took, a.err = key, v, start, took, nil
		}
		a.running = nil
		a.mu.Unlock()
		close(done)
	}()
}
