// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/netscan"
	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/server/api"
)

// maxCoverageRows bounds each list in a stored traffic coverage. The
// command line keeps at most 5,000 groups and an "other" one.
const maxCoverageRows = 5001

// maxCoverageCount bounds every count in a stored coverage, so sums over
// thousands of rows cannot overflow (review HR-1).
const maxCoverageCount = 1_000_000_000

// coverageProblem says why a scan's traffic coverage cannot be stored, or
// "" when it is consistent with itself: counts that are not negative,
// bounded and add up (each row's outcomes to its connections, the
// services and the client networks to the total, the days to at most the
// total); dates in order; lists bounded and without repeats; and suspect
// paths that name a client network and a service of this same report.
// A report that fails is kept without its coverage, and the scan says so
// (review HR-1).
func coverageProblem(c *scan.TrafficCoverage) string {
	bad := func(x scan.CoverageCounts) bool {
		for _, v := range []int{x.Connections, x.PQ, x.Classical, x.Unknown, x.Resumed, x.Failed} {
			if v < 0 || v > maxCoverageCount {
				return true
			}
		}
		return x.PQ+x.Classical+x.Unknown+x.Resumed != x.Connections
	}
	if bad(c.Total) {
		return "the total does not add up"
	}
	if len(c.Services) > maxCoverageRows || len(c.Clients) > maxCoverageRows || len(c.Days) > maxCoverageRows || len(c.SuspectPaths) > maxCoverageRows {
		return fmt.Sprintf("more than %d rows in a list", maxCoverageRows)
	}
	if c.PerRequest < 0 || c.PerRequest > c.Total.Connections {
		return "the count of requests is not valid"
	}
	if !c.From.IsZero() && c.To.Before(c.From) {
		return "it ends before it starts"
	}
	// Dates are those of real logs: from 1990 to a day past the server's
	// clock. A report dated in the future would otherwise make every
	// other source look stale (review HR-18).
	latest := time.Now().Add(24 * time.Hour)
	for _, t := range []time.Time{c.From, c.To} {
		if !t.IsZero() && (t.Before(earliestLog) || t.After(latest)) {
			return "a date is outside 1990 to tomorrow: " + t.UTC().Format("2006-01-02")
		}
	}
	for _, d := range c.Days {
		if day, err := time.Parse("2006-01-02", d.Date); err == nil && (day.Before(earliestLog) || day.After(latest)) {
			return "a day is outside 1990 to tomorrow: " + d.Date
		}
	}
	var sum scan.CoverageCounts
	services := map[string]scan.CoverageCounts{}
	for _, x := range c.Services {
		if bad(x.CoverageCounts) || !coverageService(x.Location) {
			return "a service row is not valid: " + clipText(x.Location, 80)
		}
		if _, dup := services[x.Location]; dup {
			return "a service is listed twice: " + clipText(x.Location, 80)
		}
		services[x.Location] = x.CoverageCounts
		addCounts(&sum, x.CoverageCounts)
	}
	if sum != c.Total {
		return "the services do not add up to the total"
	}
	sum = scan.CoverageCounts{}
	clients := map[string]bool{}
	for _, x := range c.Clients {
		if bad(x.CoverageCounts) || !coverageText(x.Group) || clients[x.Group] {
			return "a client network row is not valid"
		}
		clients[x.Group] = true
		addCounts(&sum, x.CoverageCounts)
	}
	if len(c.Clients) > 0 && sum != c.Total {
		return "the client networks do not add up to the total"
	}
	sum = scan.CoverageCounts{}
	days := map[string]bool{}
	for _, d := range c.Days {
		if _, err := time.Parse("2006-01-02", d.Date); err != nil || bad(d.CoverageCounts) || days[d.Date] {
			return "a day row is not valid"
		}
		days[d.Date] = true
		addCounts(&sum, d.CoverageCounts)
	}
	if sum.Connections > c.Total.Connections || sum.Failed > c.Total.Failed {
		return "the days add up to more than the total"
	}
	for _, p := range c.SuspectPaths {
		svc, ok := services[p.Service]
		if !ok || !clients[p.Client] || bad(p.CoverageCounts) || p.Failed < 1 || p.PQ > 0 ||
			p.ServicePQ < 0 || p.ServicePQ > svc.PQ || (p.Confidence != "high" && p.Confidence != "medium") {
			return "a suspect path is not valid"
		}
	}
	return ""
}

var earliestLog = time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC)

// coverageService reports whether a location is a tls:// or ssh://
// endpoint written in printable text, as the traffic reader writes them.
func coverageService(loc string) bool {
	if loc == netscan.OtherGroup {
		return true // the services past the first 5,000, counted together (review HR-14)
	}
	// Written as the reader writes it: scheme://host:port with a lower-case
	// host name or IP address and a port, so one host cannot be reported
	// again under another spelling (review HR-19).
	scheme, rest, ok := strings.Cut(loc, "://")
	if !ok || (scheme != "tls" && scheme != "ssh") {
		return false
	}
	h, port, err := net.SplitHostPort(rest)
	if err != nil || h != strings.ToLower(h) || !netscan.ValidHost(h) {
		return false
	}
	p, err := strconv.Atoi(port)
	return err == nil && p >= 1 && p <= 65535 && strconv.Itoa(p) == port
}

// coverageText reports whether s is short printable text, with no control
// characters.
func coverageText(s string) bool {
	if s == "" || len(s) > 512 {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return false
		}
	}
	return true
}

func clipText(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// checkCoverage drops a scan's traffic coverage that coverageProblem
// rejects, and says so in the scan.
func checkCoverage(res *scan.Result) {
	if res.TrafficCoverage == nil {
		return
	}
	if why := coverageProblem(res.TrafficCoverage); why != "" {
		res.TrafficCoverage = nil
		res.Skipped = append(res.Skipped, "traffic coverage left out: "+why)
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

// trafficSource is one log source's newest stored coverage.
type trafficSource struct {
	cov                     *scan.TrafficCoverage
	host, location, agentID string
	fingerprint             string // of the coverage: the same logs read twice match
}

// StaleTraffic is how long before the newest source's logs end a source's
// logs may end and still count: a source that stopped reporting no longer
// counts.
const StaleTraffic = 30 * 24 * time.Hour

// trafficSources reads and decodes the newest coverage of every log source
// once per change to the inventory; the Plan page, board report, tickets
// and Traffic page then merge it in memory instead of reading every
// stored scan result on each request (review HR-8).
func (s *Server) trafficSources() ([]trafficSource, error) {
	v, _, _, err := s.Analyze("traffic-sources", "", func(*Latest) (any, error) {
		rows, err := s.db.Query(`SELECT s.result, COALESCE(s.host,''), s.location, s.agent_id FROM scans s WHERE ` + latestCond + ` AND s.result LIKE '%"traffic_coverage"%' ORDER BY s.location`)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		out := []trafficSource{}
		for rows.Next() {
			var raw string
			var t trafficSource
			if err := rows.Scan(&raw, &t.host, &t.location, &t.agentID); err != nil {
				return nil, err
			}
			var res struct {
				TrafficCoverage *scan.TrafficCoverage `json:"traffic_coverage"`
			}
			if json.Unmarshal([]byte(raw), &res) != nil || res.TrafficCoverage == nil || coverageProblem(res.TrafficCoverage) != "" {
				continue // stored before reports were checked: left out
			}
			t.cov = res.TrafficCoverage
			b, _ := json.Marshal(t.cov)
			sum := sha256.Sum256(b)
			t.fingerprint = hex.EncodeToString(sum[:])
			out = append(out, t)
		}
		return out, rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return v.([]trafficSource), nil
}

// Traffic merges the traffic coverage of the newest scan of every log
// source: what real connections negotiated, across the estate. sc, when
// set, keeps only the services in scope (and the totals and suspect paths
// of those); client networks and days span services, so they are left out.
//
// A service several sources report is counted once, from the report with
// the lowest post-quantum share (then the most connections): the same
// logs read twice are not counted twice, and one report can never raise
// another's figures for a service (review HR-1). The total is the sum of
// the services so chosen.
func (s *Server) Traffic(sc Scoper) (api.Traffic, error) {
	out := api.Traffic{Scoped: sc != nil, Reports: []api.TrafficReport{}}
	sources, err := s.trafficSources()
	if err != nil {
		return out, err
	}
	// Agent names are read now, not from the cache, so a renamed agent
	// shows its new name (review HR-27).
	names := map[string]string{}
	if rows, err := s.db.Query(`SELECT id, name FROM agents`); err == nil {
		for rows.Next() {
			var id, name string
			if rows.Scan(&id, &name) == nil {
				names[id] = name
			}
		}
		rows.Close()
	}
	// The newest end of any source's logs: a source that ended long before
	// it has stopped reporting and is left out (review HR-9).
	// Never past the server's clock (review HR-18).
	var newest time.Time
	for _, src := range sources {
		if src.cov.To.After(newest) {
			newest = src.cov.To
		}
	}
	if limit := time.Now().Add(24 * time.Hour); newest.After(limit) {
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
	for _, src := range sources {
		c, host, location, agentID, agent := src.cov, src.host, src.location, src.agentID, names[src.agentID]
		rep := api.TrafficReport{Source: location, Agent: agent, From: c.From, To: c.To}
		if agentID == ImportAgent {
			rep.Agent = ""
		}
		switch {
		case !newest.IsZero() && !c.To.IsZero() && newest.Sub(c.To) > StaleTraffic:
			rep.Stale = true
		case seen[src.fingerprint]:
			rep.Duplicate = true
		}
		seen[src.fingerprint] = true
		if rep.Stale || rep.Duplicate {
			for _, x := range c.Services {
				if sc == nil || sc.Finding(x.Location, host) {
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
			if sc != nil && !sc.Finding(x.Location, host) {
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
		if sc != nil && rep.Services == 0 {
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
				// The command is rebuilt here from the service, never
				// taken from the report (review HR-3).
				p.Check = netscan.PQCheckCommand(p.Service)
				paths[k] = &p
			}
		}
		if sc != nil {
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
		if sc != nil || !used[src.cov] {
			continue
		}
		cov.PerRequest += src.cov.PerRequest
		for _, x := range src.cov.Clients {
			q := clients[x.Group]
			if q == nil {
				q = &scan.ClientCoverage{Group: x.Group}
				clients[x.Group] = q
			}
			addCounts(&q.CoverageCounts, x.CoverageCounts)
		}
		for _, d := range src.cov.Days {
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
	return out, nil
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

// pathBroken reports whether a scan of loc carries an agent's path check
// verdict "broken" for loc itself.
func pathBroken(res *scan.Result, loc string) bool {
	loc = canonTarget(loc)
	for _, f := range res.Findings {
		if f.Location == loc && f.Labels["path_check"] == "broken" {
			return true
		}
	}
	return false
}

// pathCheckEvents writes one audit entry when an agent's path check
// (path_check in its own config) newly finds that the network path from
// it to one of its tls:// sources drops the larger post-quantum handshake.
// Only an agent's scan of the source it was asked to scan counts: labels
// in an import, or on any other location, are not trusted, and the same
// verdict on the next scan is not repeated (review HR-2). The entry names
// the agent, and its text is cleaned of control characters.
func (s *Server) pathCheckEvents(j api.Job, res *scan.Result, wasBroken bool) {
	if j.AgentID == ImportAgent || !strings.HasPrefix(canonTarget(j.Location), "tls://") || wasBroken || !pathBroken(res, j.Location) {
		return
	}
	var name string
	s.db.QueryRow(`SELECT name FROM agents WHERE id = ?`, j.AgentID).Scan(&name)
	if name == "" {
		name = j.AgentID
	}
	s.Audit("agent "+cleanText(name), ActionTrafficPathBroken, cleanText(canonTarget(j.Location)), fmt.Sprintf("from the agent's network (host %s), a post-quantum handshake fails where a classical one succeeds: a firewall, proxy or ISP on that path drops the larger handshake", cleanText(res.Host)))
}

// canonTarget writes a job location as the agent's findings do
// (tls://host:port): a job may name tls://host, https://host or host:port
// (review HR-21).
func canonTarget(loc string) string {
	if t, err := netscan.ParseTarget(loc); err == nil {
		return t.String()
	}
	return loc
}

// cleanText replaces control characters, so text from a client cannot
// forge lines in the audit log or a SIEM.
func cleanText(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return ' '
		}
		return r
	}, Clip(s, 256))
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
		check := netscan.PQCheckCommand(p.Service)
		if check == "" {
			check = "a test by hand from that network"
		}
		s.Audit("rewrap-server", ActionTrafficSuspectPath, cleanText(p.Service), fmt.Sprintf("handshakes from %s fail (%d) while other networks reach this service with a post-quantum key exchange; confidence %s; confirm with: %s", cleanText(p.Client), p.Failed, p.Confidence, check))
	}
}
