// SPDX-License-Identifier: FSL-1.1-ALv2

package scan

import "time"

// TrafficCoverage is how much of the connections seen in traffic logs used
// a post-quantum key exchange: overall, per service, per client group and
// per day. It is written by `rewrap traffic` (the traffic_coverage section
// of the JSON report) and read by `rewrap traffic --coverage`.
type TrafficCoverage struct {
	From     time.Time         `json:"from,omitempty"`
	To       time.Time         `json:"to,omitempty"`
	Total    CoverageCounts    `json:"total"`
	Services []ServiceCoverage `json:"services"`
	// Clients groups client addresses by network (IPv4 /24, IPv6 /64), so
	// no single person's address is kept.
	Clients []ClientCoverage `json:"clients"`
	Days    []DayCoverage    `json:"days"`
}

// CoverageCounts counts connections by what their key exchange was.
// Resumed sessions reuse an earlier key exchange and are counted apart;
// Unknown is a connection whose log did not say, or named a group Rewrap
// does not recognise.
type CoverageCounts struct {
	Connections int `json:"connections"`
	PQ          int `json:"post_quantum"`
	Classical   int `json:"classical"`
	Unknown     int `json:"unknown"`
	Resumed     int `json:"resumed"`
	Failed      int `json:"failed_handshakes"`
}

// Share is the post-quantum share of the connections whose key exchange is
// known, in percent, and false when none is known.
func (c CoverageCounts) Share() (float64, bool) {
	n := c.PQ + c.Classical
	if n == 0 {
		return 0, false
	}
	return 100 * float64(c.PQ) / float64(n), true
}

// ServiceCoverage is one server endpoint: tls://host:port or ssh://host:port.
type ServiceCoverage struct {
	Location string `json:"location"`
	CoverageCounts
}

// ClientCoverage is one client network. NeverPQ marks a group with
// classical connections and no post-quantum one: clients to update.
type ClientCoverage struct {
	Group string `json:"group"`
	CoverageCounts
	NeverPQ bool `json:"never_post_quantum,omitempty"`
}

// DayCoverage is one UTC day.
type DayCoverage struct {
	Date string `json:"date"` // YYYY-MM-DD
	CoverageCounts
}
