// SPDX-License-Identifier: FSL-1.1-ALv2

package finder

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/miteshpant/rewrap/pkg/plan"
	"github.com/miteshpant/rewrap/pkg/sources"
)

// HostPort is a service to list for every host a CMDB names: a CMDB says a
// machine exists, not which ports it serves.
type HostPort struct {
	Proto string // "tls" or "ssh"
	Port  int
}

// ParseHostPorts reads "tls:443,ssh:22".
func ParseHostPorts(s string) ([]HostPort, error) {
	var out []HostPort
	for _, item := range strings.Split(s, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		proto, port, ok := strings.Cut(item, ":")
		n, err := strconv.Atoi(port)
		if !ok || (proto != "tls" && proto != "ssh") || err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("host port %q: tls:PORT or ssh:PORT", item)
		}
		out = append(out, HostPort{proto, n})
	}
	return out, nil
}

// CMDB reads a CMDB or spreadsheet export (CSV, or ServiceNow JSON), as
// `rewrap owners import` does, and adds what it names, each with its
// application as the system and its owner (or support group):
//
//   - a bucket becomes an s3 source;
//   - a database, TLS or SSH URL becomes a source of that type;
//   - a host becomes one source per hostPorts entry (tls:443 by default
//     in the CLI), since a CMDB does not say which ports a host serves.
//
// Local paths (scanned by an agent on their host), wildcards and anything
// else are skipped and counted, never guessed.
func (f *Finder) CMDB(data []byte, name string, hostPorts []HostPort) error {
	imp, err := plan.Import(data, plan.ImportOptions{Source: "import: " + name})
	if err != nil {
		return fmt.Errorf("cmdb %s: %w", name, err)
	}
	skipped := map[string]int{}
	for _, sys := range imp.Systems {
		owner := sys.Owner
		if owner == "" {
			owner = sys.Team
		}
		add := func(typ, loc string) {
			f.Add(sources.Source{Type: typ, Location: loc, System: sys.Name, Owner: owner, FoundBy: "cmdb"})
		}
		for _, p := range sys.Patterns {
			switch kind, v, _ := strings.Cut(p, ":"); {
			case strings.ContainsAny(p, "*?"):
				skipped["wildcard patterns"]++
			case kind == "bucket":
				add(sources.TypeS3, "s3://"+v+"/")
			case kind == "host":
				for _, hp := range hostPorts {
					add(hp.Proto, hp.Proto+"://"+net.JoinHostPort(v, strconv.Itoa(hp.Port)))
				}
			case strings.HasPrefix(p, "s3://"):
				add(sources.TypeS3, p)
			case strings.HasPrefix(p, "postgres://"), strings.HasPrefix(p, "postgresql://"):
				add(sources.TypePostgres, p)
			case strings.HasPrefix(p, "mysql://"):
				add(sources.TypeMySQL, p)
			case strings.HasPrefix(p, "tls://"):
				add(sources.TypeTLS, p)
			case strings.HasPrefix(p, "ssh://"):
				add(sources.TypeSSH, p)
			case strings.HasPrefix(p, "/") || strings.Contains(p, `\`):
				skipped["local paths (scanned by an agent on their host)"]++
			default:
				skipped["entries of no scannable kind"]++
			}
		}
	}
	if imp.Skipped > 0 {
		skipped["rows without an application or any asset"] += imp.Skipped
	}
	if imp.Retired > 0 {
		skipped["retired or decommissioned rows"] += imp.Retired
	}
	keys := make([]string, 0, len(skipped))
	for k := range skipped {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		f.Skip(fmt.Sprintf("cmdb %s: %d %s", name, skipped[k], k))
	}
	for _, w := range imp.Warnings {
		f.Note(fmt.Sprintf("cmdb %s: %s", name, w))
	}
	return nil
}
