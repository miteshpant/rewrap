// SPDX-License-Identifier: FSL-1.1-ALv2

package plan

import (
	"sort"

	"github.com/miteshpant/rewrap/pkg/scan"
)

// TrafficSummary is what traffic logs say about the organization's
// connections, for the board report: the post-quantum share overall and
// per application.
type TrafficSummary struct {
	scan.CoverageCounts
	Share        *float64     `json:"share,omitempty"` // percent of connections with a known key exchange
	SuspectPaths int          `json:"suspect_paths"`
	Applications []AppTraffic `json:"applications"`
	// Unowned counts the connections to services no system claims.
	Unowned scan.CoverageCounts `json:"unowned"`
}

// AppTraffic is one application's share of post-quantum connections.
type AppTraffic struct {
	System string `json:"system"`
	Name   string `json:"name"`
	Owner  string `json:"owner,omitempty"`
	scan.CoverageCounts
	Share        *float64 `json:"share,omitempty"`
	Services     int      `json:"services"`
	SuspectPaths int      `json:"suspect_paths"`
}

func shareOf(c scan.CoverageCounts) *float64 {
	if s, ok := c.Share(); ok {
		return &s
	}
	return nil
}

func addTo(to *scan.CoverageCounts, c scan.CoverageCounts) {
	to.Connections += c.Connections
	to.PQ += c.PQ
	to.Classical += c.Classical
	to.Unknown += c.Unknown
	to.Resumed += c.Resumed
	to.Failed += c.Failed
}

// TrafficByApplication groups a traffic coverage's services by the system
// that claims each (as findings are matched), lowest post-quantum share
// first; applications whose services were not seen are left out.
func TrafficByApplication(cov *scan.TrafficCoverage, systems []System) *TrafficSummary {
	if cov == nil {
		return nil
	}
	sum := &TrafficSummary{CoverageCounts: cov.Total, Share: shareOf(cov.Total), SuspectPaths: len(cov.SuspectPaths), Applications: []AppTraffic{}}
	apps := map[string]*AppTraffic{}
	app := func(loc string) *AppTraffic {
		sys := Match(loc, systems)
		if sys == nil {
			return nil
		}
		a := apps[sys.ID]
		if a == nil {
			a = &AppTraffic{System: sys.ID, Name: sys.Name, Owner: sys.Owner}
			apps[sys.ID] = a
		}
		return a
	}
	for _, s := range cov.Services {
		if a := app(s.Location); a != nil {
			addTo(&a.CoverageCounts, s.CoverageCounts)
			a.Services++
		} else {
			addTo(&sum.Unowned, s.CoverageCounts)
		}
	}
	for _, p := range cov.SuspectPaths {
		if a := app(p.Service); a != nil {
			a.SuspectPaths++
		}
	}
	for _, a := range apps {
		a.Share = shareOf(a.CoverageCounts)
		sum.Applications = append(sum.Applications, *a)
	}
	sort.Slice(sum.Applications, func(i, j int) bool {
		a, b := sum.Applications[i], sum.Applications[j]
		if (a.Share == nil) != (b.Share == nil) {
			return a.Share != nil
		}
		if a.Share != nil && *a.Share != *b.Share {
			return *a.Share < *b.Share
		}
		return a.Name < b.Name
	})
	return sum
}
