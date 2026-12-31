// SPDX-License-Identifier: FSL-1.1-ALv2

// Package trafficmerge merges the traffic coverage of several log sources
// into one view of what real connections negotiated: the control plane's
// Traffic page and board report, and the rewrap board command, use the same
// rules (TR-3).
package trafficmerge

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/netscan"
	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/server/api"
)

// Stale is how long before the newest source's logs end a source's logs may
// end and still count: a source that stopped reporting no longer counts.
const Stale = 30 * 24 * time.Hour

// Source is one log source's newest coverage.
type Source struct {
	Cov            *scan.TrafficCoverage
	Host, Location string
	Agent          string // the agent that read the logs; empty for an import
	// Fingerprint identifies the coverage, so the same logs read twice
	// match; Fingerprint computes it when empty.
	Fingerprint string
}

// Fingerprint is a hash of the coverage report.
func Fingerprint(c *scan.TrafficCoverage) string {
	b, _ := json.Marshal(c)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Merge merges the traffic coverage of the newest scan of every log
// source: what real connections negotiated, across the estate. inScope, when
// set, keeps only the services in scope (and the totals and suspect paths
// of those); client networks and days span services, so they are left out.
//
// A service several sources report is counted once, from the report with
// the lowest post-quantum share (then the most connections): the same
// logs read twice are not counted twice, and one report can never raise
// another's figures for a service (review HR-1). The total is the sum of
// the services so chosen.
func Merge(sources []Source, inScope func(location, host string) bool, now time.Time) api.Traffic {
	out := api.Traffic{Scoped: inScope != nil, Reports: []api.TrafficReport{}}
	fps := make([]string, len(sources))
	for i, s := range sources {
		if fps[i] = s.Fingerprint; fps[i] == "" {
			fps[i] = Fingerprint(s.Cov)
		}
	}
	// The newest end of any source's logs: a source that ended long before
	// it has stopped reporting and is left out (review HR-9).
	// Never past the server's clock (review HR-18).
	var newest time.Time
	for _, src := range sources {
		if src.Cov.To.After(newest) {
			newest = src.Cov.To
		}
	}
	if limit := now.Add(24 * time.Hour); newest.After(limit) {
		newest = limit
	}
	seen := map[string]bool{}
	cov := &scan.TrafficCoverage{}
	// Per host, the figures of one source: the most cautious. Another
	// source cannot add a port, a differently written address or extra
	// connections to a host someone else reports (review HR-19).
	type hostFigures struct {
		sum      scan.CoverageCounts
		services map[string]scan.CoverageCounts
		from     *scan.TrafficCoverage // the source the figures come from
	}
	hosts := map[string]*hostFigures{}
	clients := map[string]*scan.ClientCoverage{}
	days := map[string]*scan.CoverageCounts{}
	paths := map[[2]string]*scan.SuspectPath{}
	for i, src := range sources {
		c, host, location := src.Cov, src.Host, src.Location
		rep := api.TrafficReport{Source: location, Agent: src.Agent, From: c.From, To: c.To}
		switch {
		case !newest.IsZero() && !c.To.IsZero() && newest.Sub(c.To) > Stale:
			rep.Stale = true
		case seen[fps[i]]:
			rep.Duplicate = true
		}
		seen[fps[i]] = true
		if rep.Stale || rep.Duplicate {
			for _, x := range c.Services {
				if inScope == nil || inScope(x.Location, host) {
					addCounts(&rep.CoverageCounts, x.CoverageCounts)
					rep.Services++
				}
			}
			if sh, ok := rep.CoverageCounts.Share(); ok {
				rep.Share = &sh
			}
			if rep.Services > 0 {
				out.Reports = append(out.Reports, rep)
			}
			continue
		}
		mine := map[string]*hostFigures{}
		for _, x := range c.Services {
			if inScope != nil && !inScope(x.Location, host) {
				continue
			}
			addCounts(&rep.CoverageCounts, x.CoverageCounts)
			rep.Services++
			hk := serviceHost(x.Location)
			if mine[hk] == nil {
				mine[hk] = &hostFigures{services: map[string]scan.CoverageCounts{}, from: c}
			}
			addCounts(&mine[hk].sum, x.CoverageCounts)
			mine[hk].services[x.Location] = x.CoverageCounts
		}
		for hk, f := range mine {
			if have := hosts[hk]; have == nil || cautious(f.sum, have.sum) {
				hosts[hk] = f
			}
		}
		if sh, ok := rep.CoverageCounts.Share(); ok {
			rep.Share = &sh
		}
		if rep.Services > 0 {
			out.Reports = append(out.Reports, rep)
		}
		// A person limited to some applications sees only the sources that
		// report their services, and only their dates (review HR-13).
		if inScope != nil && rep.Services == 0 {
			continue
		}
		out.Sources++
		if !c.From.IsZero() && (cov.From.IsZero() || c.From.Before(cov.From)) {
			cov.From = c.From
		}
		if c.To.After(cov.To) {
			cov.To = c.To
		}
		for _, p := range c.SuspectPaths {
			if inScope != nil && !inScope(p.Service, host) {
				continue
			}
			k := [2]string{p.Client, p.Service}
			if q := paths[k]; q != nil {
				addCounts(&q.CoverageCounts, p.CoverageCounts)
				q.ServicePQ += p.ServicePQ
				if p.Confidence == "high" {
					q.Confidence = "high"
				}
			} else {
				p := p
				// The command is rebuilt here from the service, never
				// taken from the report (review HR-3).
				p.Check = netscan.PQCheckCommand(p.Service)
				paths[k] = &p
			}
		}
		if inScope != nil {
			continue
		}
	}
	// Client networks and days are added up only from the sources whose
	// figures are used for at least one host: a report that changes no
	// host's figures adds nothing, so it cannot clear a network's
	// never-post-quantum mark (review HR-19).
	used := map[*scan.TrafficCoverage]bool{}
	for _, f := range hosts {
		used[f.from] = true
	}
	for _, src := range sources {
		if inScope != nil || !used[src.Cov] {
			continue
		}
		cov.PerRequest += src.Cov.PerRequest
		for _, x := range src.Cov.Clients {
			q := clients[x.Group]
			if q == nil {
				q = &scan.ClientCoverage{Group: x.Group}
				clients[x.Group] = q
			}
			addCounts(&q.CoverageCounts, x.CoverageCounts)
		}
		for _, d := range src.Cov.Days {
			if days[d.Date] == nil {
				days[d.Date] = &scan.CoverageCounts{}
			}
			addCounts(days[d.Date], d.CoverageCounts)
		}
	}
	cov.Services, cov.Clients, cov.Days = []scan.ServiceCoverage{}, []scan.ClientCoverage{}, []scan.DayCoverage{}
	for _, f := range hosts {
		for k, v := range f.services {
			cov.Services = append(cov.Services, scan.ServiceCoverage{Location: k, CoverageCounts: v})
			addCounts(&cov.Total, v)
		}
	}
	// Never more requests than connections: a used source may also report
	// hosts another source's figures were taken for (review HR-25).
	cov.PerRequest = min(cov.PerRequest, cov.Total.Connections)
	sort.Slice(cov.Services, func(i, j int) bool {
		return worseCounts(cov.Services[i].CoverageCounts, cov.Services[j].CoverageCounts, cov.Services[i].Location, cov.Services[j].Location)
	})
	for _, v := range clients {
		v.NeverPQ = v.PQ == 0 && v.Classical > 0
		cov.Clients = append(cov.Clients, *v)
	}
	sort.Slice(cov.Clients, func(i, j int) bool {
		return worseCounts(cov.Clients[i].CoverageCounts, cov.Clients[j].CoverageCounts, cov.Clients[i].Group, cov.Clients[j].Group)
	})
	for k, v := range days {
		cov.Days = append(cov.Days, scan.DayCoverage{Date: k, CoverageCounts: *v})
	}
	sort.Slice(cov.Days, func(i, j int) bool { return cov.Days[i].Date < cov.Days[j].Date })
	for _, p := range paths {
		cov.SuspectPaths = append(cov.SuspectPaths, *p)
	}
	sort.Slice(cov.SuspectPaths, func(i, j int) bool {
		a, b := cov.SuspectPaths[i], cov.SuspectPaths[j]
		if a.Confidence != b.Confidence {
			return a.Confidence == "high"
		}
		if a.Failed != b.Failed {
			return a.Failed > b.Failed
		}
		return a.Client+a.Service < b.Client+b.Service
	})
	out.Coverage = cov
	if sh, ok := cov.Total.Share(); ok {
		out.Share = &sh
	}
	return out
}

func addCounts(to *scan.CoverageCounts, c scan.CoverageCounts) {
	to.Connections += c.Connections
	to.PQ += c.PQ
	to.Classical += c.Classical
	to.Unknown += c.Unknown
	to.Resumed += c.Resumed
	to.Failed += c.Failed
}

// serviceHost is the host of a tls:// or ssh:// location ("other" for the
// overflow row), so a host's services are taken from one source.
func serviceHost(loc string) string {
	rest := loc
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	if h, _, err := net.SplitHostPort(rest); err == nil {
		return h
	}
	return rest
}

// cautious reports whether a's figures for a service are more cautious
// than b's: a lower post-quantum share (a share not known counts as
// lowest), then more connections.
func cautious(a, b scan.CoverageCounts) bool {
	sa, oka := a.Share()
	sb, okb := b.Share()
	switch {
	case oka != okb:
		return !oka
	case oka && sa != sb:
		return sa < sb
	}
	return a.Connections > b.Connections
}

// worseCounts orders lowest post-quantum share first, unknown shares last.
func worseCounts(a, b scan.CoverageCounts, an, bn string) bool {
	sa, oka := a.Share()
	sb, okb := b.Share()
	if oka != okb {
		return oka
	}
	if oka && sa != sb {
		return sa < sb
	}
	if a.Classical != b.Classical {
		return a.Classical > b.Classical
	}
	return an < bn
}
