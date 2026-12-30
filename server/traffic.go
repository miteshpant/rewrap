// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"

	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/server/api"
)

// maxCoverageRows bounds each list in a stored traffic coverage; an
// upload with more is cut, and a cut list is said so in its sources.
const maxCoverageRows = 5000

// checkCoverage keeps a scan's traffic coverage only when it is consistent
// with itself: no negative count, a total equal to the sum of its
// services, and bounded lists. A client cannot raise the post-quantum
// share by sending a total its own services do not add up to.
func checkCoverage(res *scan.Result) {
	c := res.TrafficCoverage
	if c == nil {
		return
	}
	bad := func(x scan.CoverageCounts) bool {
		return x.Connections < 0 || x.PQ < 0 || x.Classical < 0 || x.Unknown < 0 || x.Resumed < 0 || x.Failed < 0 ||
			x.PQ+x.Classical+x.Unknown+x.Resumed != x.Connections
	}
	var sum scan.CoverageCounts
	for _, s := range c.Services {
		if bad(s.CoverageCounts) {
			res.TrafficCoverage = nil
			return
		}
		addCounts(&sum, s.CoverageCounts)
	}
	if bad(c.Total) || sum != c.Total {
		res.TrafficCoverage = nil
		return
	}
	if len(c.Services) > maxCoverageRows {
		c.Services = c.Services[:maxCoverageRows]
	}
	if len(c.Clients) > maxCoverageRows {
		c.Clients = c.Clients[:maxCoverageRows]
	}
	if len(c.Days) > maxCoverageRows {
		c.Days = c.Days[:maxCoverageRows]
	}
	if len(c.SuspectPaths) > maxCoverageRows {
		c.SuspectPaths = c.SuspectPaths[:maxCoverageRows]
	}
}

func addCounts(to *scan.CoverageCounts, c scan.CoverageCounts) {
	to.Connections += c.Connections
	to.PQ += c.PQ
	to.Classical += c.Classical
	to.Unknown += c.Unknown
	to.Resumed += c.Resumed
	to.Failed += c.Failed
}

// Traffic merges the traffic coverage of the newest scan of every log
// source: what real connections negotiated, across the estate. sc, when
// set, keeps only the services in scope (and the totals and suspect paths
// of those); client networks and days span services, so they are left out.
func (s *Server) Traffic(sc Scoper) (api.Traffic, error) {
	out := api.Traffic{Scoped: sc != nil}
	rows, err := s.db.Query(`SELECT s.result, COALESCE(s.host,'') FROM scans s WHERE ` + latestCond + ` AND s.result LIKE '%"traffic_coverage"%' ORDER BY s.location`)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	cov := &scan.TrafficCoverage{}
	services := map[string]*scan.CoverageCounts{}
	clients := map[string]*scan.ClientCoverage{}
	days := map[string]*scan.CoverageCounts{}
	paths := map[[2]string]*scan.SuspectPath{}
	for rows.Next() {
		var raw, host string
		if err := rows.Scan(&raw, &host); err != nil {
			return out, err
		}
		var res struct {
			TrafficCoverage *scan.TrafficCoverage `json:"traffic_coverage"`
		}
		if json.Unmarshal([]byte(raw), &res) != nil || res.TrafficCoverage == nil {
			continue
		}
		c := res.TrafficCoverage
		out.Sources++
		if !c.From.IsZero() && (cov.From.IsZero() || c.From.Before(cov.From)) {
			cov.From = c.From
		}
		if c.To.After(cov.To) {
			cov.To = c.To
		}
		for _, x := range c.Services {
			if sc != nil && !sc.Finding(x.Location, host) {
				continue
			}
			if services[x.Location] == nil {
				services[x.Location] = &scan.CoverageCounts{}
			}
			addCounts(services[x.Location], x.CoverageCounts)
			addCounts(&cov.Total, x.CoverageCounts)
		}
		for _, p := range c.SuspectPaths {
			if sc != nil && !sc.Finding(p.Service, host) {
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
				paths[k] = &p
			}
		}
		if sc != nil {
			continue
		}
		for _, x := range c.Clients {
			q := clients[x.Group]
			if q == nil {
				q = &scan.ClientCoverage{Group: x.Group}
				clients[x.Group] = q
			}
			addCounts(&q.CoverageCounts, x.CoverageCounts)
		}
		for _, d := range c.Days {
			if days[d.Date] == nil {
				days[d.Date] = &scan.CoverageCounts{}
			}
			addCounts(days[d.Date], d.CoverageCounts)
		}
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	cov.Services, cov.Clients, cov.Days = []scan.ServiceCoverage{}, []scan.ClientCoverage{}, []scan.DayCoverage{}
	for k, v := range services {
		cov.Services = append(cov.Services, scan.ServiceCoverage{Location: k, CoverageCounts: *v})
	}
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
	return out, nil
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

func (s *Server) traffic(w http.ResponseWriter, _ *http.Request, p *api.Principal) {
	sc, err := s.ScoperFor(p)
	if err != nil {
		writeErr(w, 403, err.Error())
		return
	}
	t, err := s.Traffic(sc)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, t)
}

// Thresholds for traffic events.
const (
	// ShareDropPoints is the fall in post-quantum share, in points, between
	// two scans of the same log source that is reported.
	ShareDropPoints = 5.0
	// FailureRisePoints is the rise in the failed-handshake rate, in
	// points, that is reported.
	FailureRisePoints = 2.0
)

// Audit actions for traffic events. The audit log is what reaches a SIEM.
const (
	ActionTrafficShareDropped = "traffic.share_dropped"
	ActionTrafficFailuresRose = "traffic.failures_rose"
	ActionTrafficSuspectPath  = "traffic.suspect_path"
	ActionTrafficPathBroken   = "traffic.path_broken"
)

// pathCheckEvents writes an audit entry for each endpoint an agent found,
// with its path check (path_check in the agent config), to drop the
// larger post-quantum handshake from its network: a confirmed lead.
func (s *Server) pathCheckEvents(res *scan.Result) {
	for _, f := range res.Findings {
		if f.Labels["path_check"] == "broken" {
			s.Audit("rewrap-server", ActionTrafficPathBroken, f.Location, fmt.Sprintf("from %s, a post-quantum handshake fails where a classical one succeeds: a firewall, proxy or ISP on that path drops the larger handshake", f.Labels["path_check_from"]))
		}
	}
}

func failRate(c scan.CoverageCounts) (float64, bool) {
	n := c.Connections + c.Failed
	if n == 0 {
		return 0, false
	}
	return 100 * float64(c.Failed) / float64(n), true
}

// trafficEvents writes audit entries (and so SIEM events) when a log
// source's newer scan shows its post-quantum share fell, its failed
// handshakes rose, or a network path newly looks like it drops the larger
// handshake. The first scan of a source raises only suspect paths.
func (s *Server) trafficEvents(source string, prev, cur *scan.TrafficCoverage) {
	if cur == nil {
		return
	}
	if prev != nil {
		if a, ok := prev.Total.Share(); ok {
			if b, ok := cur.Total.Share(); ok && a-b >= ShareDropPoints {
				s.Audit("rewrap-server", ActionTrafficShareDropped, source, fmt.Sprintf("post-quantum share of connections fell from %.1f%% to %.1f%% (%d of %d connections with a known key exchange)", a, b, cur.Total.PQ, cur.Total.PQ+cur.Total.Classical))
			}
		}
		if a, ok := failRate(prev.Total); ok {
			if b, ok := failRate(cur.Total); ok && b-a >= FailureRisePoints && cur.Total.Failed > prev.Total.Failed {
				s.Audit("rewrap-server", ActionTrafficFailuresRose, source, fmt.Sprintf("failed handshakes rose from %.1f%% to %.1f%% of attempts (%d failed)", a, b, cur.Total.Failed))
			}
		}
	}
	seen := map[[2]string]bool{}
	if prev != nil {
		for _, p := range prev.SuspectPaths {
			seen[[2]string{p.Client, p.Service}] = true
		}
	}
	n := 0
	for _, p := range cur.SuspectPaths {
		if seen[[2]string{p.Client, p.Service}] {
			continue
		}
		if n++; n > 20 {
			s.Audit("rewrap-server", ActionTrafficSuspectPath, source, fmt.Sprintf("and %d more new suspect paths (see the Traffic page)", len(cur.SuspectPaths)-20))
			break
		}
		s.Audit("rewrap-server", ActionTrafficSuspectPath, p.Service, fmt.Sprintf("handshakes from %s fail (%d) while other networks reach this service with a post-quantum key exchange; confidence %s; confirm with: %s", p.Client, p.Failed, p.Confidence, p.Check))
	}
}
