// SPDX-License-Identifier: FSL-1.1-ALv2

package netscan

import (
	"net"
	"sort"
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

type coverage struct {
	total    scan.CoverageCounts
	services map[string]*scan.CoverageCounts
	clients  map[string]*scan.CoverageCounts
	days     map[string]*scan.CoverageCounts
	from, to time.Time
}

func newCoverage() *coverage {
	return &coverage{services: map[string]*scan.CoverageCounts{}, clients: map[string]*scan.CoverageCounts{}, days: map[string]*scan.CoverageCounts{}}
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
		key = "other"
		if c := m[key]; c != nil {
			return c
		}
	}
	c := &scan.CoverageCounts{}
	m[key] = c
	return c
}

// note records one connection to service from client at ts.
func (c *coverage) note(service, client string, ts time.Time, outcome string) {
	bump(&c.total, outcome)
	bump(bucket(c.services, service), outcome)
	bump(bucket(c.clients, clientGroup(client)), outcome)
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
	out := &scan.TrafficCoverage{From: c.from, To: c.to, Total: c.total, Services: []scan.ServiceCoverage{}, Clients: []scan.ClientCoverage{}, Days: []scan.DayCoverage{}}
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
