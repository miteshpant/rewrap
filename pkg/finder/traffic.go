// SPDX-License-Identifier: FSL-1.1-ALv2

package finder

import (
	"fmt"
	"net"
	"path/filepath"
	"strconv"

	"github.com/miteshpant/rewrap/pkg/netscan"
	"github.com/miteshpant/rewrap/pkg/sources"
)

// Traffic reads network sensor and firewall logs (Zeek ssl.log and ssh.log,
// firewall TLS or decryption logs as CSV, PAN-OS included) and adds every
// TLS and SSH server they show connections to, whether or not anyone listed
// it. Each log location is added too, as a logs source, so the scanner also
// reports what those connections negotiated. Nothing is contacted.
func (f *Finder) Traffic(paths []string) error {
	o := netscan.NewObserver()
	for _, p := range paths {
		if err := o.ReadPath(p); err != nil {
			f.Skip(fmt.Sprintf("logs %s: %v", p, err))
			continue
		}
		if abs, err := filepath.Abs(p); err == nil {
			f.Add(sources.Source{Type: sources.TypeLogs, Location: abs, FoundBy: "traffic"})
		}
	}
	for _, e := range o.Errors() {
		f.Skip("logs: " + e)
	}
	eps := o.Endpoints()
	if o.Records == 0 {
		f.Skip("the logs hold no TLS or SSH connections (for a firewall log, check that successful handshakes are logged)")
	}
	for _, e := range eps {
		typ := sources.TypeTLS
		if e.Proto == "ssh" {
			typ = sources.TypeSSH
		}
		f.Add(sources.Source{
			Type:     typ,
			Location: e.Proto + "://" + net.JoinHostPort(e.Host, e.Port),
			FoundBy:  "traffic",
			Labels: map[string]string{
				"observed_connections": strconv.Itoa(e.Connections),
				"observed_clients":     strconv.Itoa(e.Clients),
				"observed_pq":          strconv.Itoa(e.PQ),
			},
		})
	}
	return nil
}
