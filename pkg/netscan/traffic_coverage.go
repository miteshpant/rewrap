// SPDX-License-Identifier: FSL-1.1-ALv2

package netscan

import (
	"net"
	"sort"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/scan"
)

// Outcomes of one connection, for coverage.
const (
	outPQ        = "pq"
	outClassical = "classical"
	outUnknown   = "unknown"
	outResumed   = "resumed"
	outFailed    = "failed"
)

// maxGroups bounds the client groups and services kept for coverage; the
// rest are counted under "other".
const maxGroups = 5000

// OtherGroup names the row that counts every service or client network
// past the first 5,000.
const OtherGroup = "other"

type coverage struct {
	total    scan.CoverageCounts
	services map[string]*scan.CoverageCounts
	clients  map[string]*scan.CoverageCounts
	days     map[string]*scan.CoverageCounts
	paths    map[pathKey]*pathAgg
	from, to time.Time

	perRequest int // connections counted from access log lines with no connection number
}

type pathKey struct{ client, service string }

type pathAgg struct {
	scan.CoverageCounts
	errors counter
}

func newCoverage() *coverage {
	return &coverage{services: map[string]*scan.CoverageCounts{}, clients: map[string]*scan.CoverageCounts{}, days: map[string]*scan.CoverageCounts{}, paths: map[pathKey]*pathAgg{}}
}

func bump(c *scan.CoverageCounts, outcome string) {
	switch outcome {
	case outFailed:
		c.Failed++
		return
	case outPQ:
		c.PQ++
	case outClassical:
		c.Classical++
	case outResumed:
		c.Resumed++
	default:
		c.Unknown++
	}
	c.Connections++
}

func bucket(m map[string]*scan.CoverageCounts, key string) *scan.CoverageCounts {
	if c := m[key]; c != nil {
		return c
	}
	if len(m) >= maxGroups {
		key = OtherGroup
		if c := m[key]; c != nil {
			return c
		}
	}
	c := &scan.CoverageCounts{}
	m[key] = c
	return c
}

// note records one connection to service from client at ts; errText is
// the log's error for a failed handshake.
func (c *coverage) note(service, client string, ts time.Time, outcome, errText string) {
	bump(&c.total, outcome)
	bump(bucket(c.services, service), outcome)
	group := clientGroup(client)
	bump(bucket(c.clients, group), outcome)
	k := pathKey{group, service}
	p := c.paths[k]
	if p == nil && len(c.paths) < 4*maxGroups {
		p = &pathAgg{errors: counter{}}
		c.paths[k] = p
	}
	if p != nil {
		bump(&p.CoverageCounts, outcome)
		if errText != "" && len(p.errors) < 10 {
			p.errors.add(printable(errText, 120))
		}
	}
	if !ts.IsZero() {
		bump(bucket(c.days, ts.UTC().Format("2006-01-02")), outcome)
		if c.from.IsZero() || ts.Before(c.from) {
			c.from = ts
		}
		if ts.After(c.to) {
			c.to = ts
		}
	}
}

// clientGroup is the network a client address belongs to: IPv4 /24, IPv6
// /64. A name stays as it is; no address is "unknown".
func clientGroup(client string) string {
	if client == "" {
		return "unknown"
	}
	client = clientAddr(client)
	ip := net.ParseIP(client)
	if ip == nil {
		return client
	}
	if v4 := ip.To4(); v4 != nil {
		return (&net.IPNet{IP: v4.Mask(net.CIDRMask(24, 32)), Mask: net.CIDRMask(24, 32)}).String()
	}
	return (&net.IPNet{IP: ip.Mask(net.CIDRMask(64, 128)), Mask: net.CIDRMask(64, 128)}).String()
}

// result turns the counts into the report: services and client groups
// with the lowest post-quantum share first (then the most connections),
// days in order.
func (c *coverage) result() *scan.TrafficCoverage {
	out := &scan.TrafficCoverage{From: c.from, To: c.to, Total: c.total, Services: []scan.ServiceCoverage{}, Clients: []scan.ClientCoverage{}, Days: []scan.DayCoverage{}, PerRequest: c.perRequest}
	for k, v := range c.services {
		out.Services = append(out.Services, scan.ServiceCoverage{Location: k, CoverageCounts: *v})
	}
	sort.Slice(out.Services, func(i, j int) bool {
		return worse(out.Services[i].CoverageCounts, out.Services[j].CoverageCounts, out.Services[i].Location, out.Services[j].Location)
	})
	for k, v := range c.clients {
		out.Clients = append(out.Clients, scan.ClientCoverage{Group: k, CoverageCounts: *v, NeverPQ: v.PQ == 0 && v.Classical > 0})
	}
	sort.Slice(out.Clients, func(i, j int) bool {
		return worse(out.Clients[i].CoverageCounts, out.Clients[j].CoverageCounts, out.Clients[i].Group, out.Clients[j].Group)
	})
	for k, v := range c.days {
		out.Days = append(out.Days, scan.DayCoverage{Date: k, CoverageCounts: *v})
	}
	sort.Slice(out.Days, func(i, j int) bool { return out.Days[i].Date < out.Days[j].Date })
	out.SuspectPaths = c.suspects()
	return out
}

// suspects finds client networks whose handshakes to a service fail while
// other networks reach the same service with a post-quantum key exchange,
// and fail more often than those networks do. The server supports
// post-quantum key exchange, so the path (a firewall, proxy or ISP) is the
// suspect. A log cannot say which handshake was dropped, so each is a lead
// for pqcheck, run from that network, to confirm.
func (c *coverage) suspects() []scan.SuspectPath {
	var out []scan.SuspectPath
	for k, p := range c.paths {
		if p.Failed == 0 || p.PQ > 0 || k.client == OtherGroup || k.service == OtherGroup {
			continue
		}
		svc := c.services[k.service]
		if svc == nil {
			continue
		}
		elsePQ := svc.PQ - p.PQ
		elseFailed, elseTried := svc.Failed-p.Failed, svc.Connections+svc.Failed-p.Connections-p.Failed
		if elsePQ == 0 || elseTried <= 0 {
			continue
		}
		if float64(p.Failed)/float64(p.Connections+p.Failed) <= float64(elseFailed)/float64(elseTried) {
			continue // fails no more than everyone else: the server, not this path
		}
		conf := "medium"
		if p.Classical > 0 {
			conf = "high"
		}
		check := PQCheckCommand(k.service) // "" for SSH and for names unsafe to paste
		out = append(out, scan.SuspectPath{Client: k.client, Service: k.service, CoverageCounts: p.CoverageCounts,
			ServicePQ: elsePQ, Confidence: conf, Errors: p.errors.sorted(), Check: check})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Confidence != out[j].Confidence {
			return out[i].Confidence == "high"
		}
		if out[i].Failed != out[j].Failed {
			return out[i].Failed > out[j].Failed
		}
		if out[i].Client != out[j].Client {
			return out[i].Client < out[j].Client
		}
		return out[i].Service < out[j].Service
	})
	if len(out) > maxGroups {
		out = out[:maxGroups] // the strongest leads, as a stored report allows (review HR-14)
	}
	return out
}

// worse orders by post-quantum share, lowest first (unknown shares last),
// then by classical connections, most first, then by name.
func worse(a, b scan.CoverageCounts, an, bn string) bool {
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
	if a.Connections != b.Connections {
		return a.Connections > b.Connections
	}
	return an < bn
}

// clientAddr reduces a client field to its address, so clients are
// grouped by network (review HR-6). Of a forwarded-for list it takes the
// last entry, the address the proxy itself saw: the entries before it are
// whatever the client wrote (review HR-24). It drops a port ("ip:port",
// "[v6]:port", "name:port"), brackets and an IPv6 zone.
func clientAddr(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, ','); i >= 0 {
		s = strings.TrimSpace(s[i+1:])
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	if i := strings.IndexByte(s, '%'); i >= 0 && strings.Contains(s, ":") {
		s = s[:i]
	}
	return s
}
