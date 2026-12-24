// SPDX-License-Identifier: FSL-1.1-ALv2

package finder

import (
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"

	"github.com/miteshpant/rewrap/pkg/plan"
	"github.com/miteshpant/rewrap/pkg/sources"
)

// Reconciliation compares what discovery found with what a CMDB says.
type Reconciliation struct {
	CMDBAssets int      `json:"cmdb_assets"` // hosts and buckets the CMDB names, each counted once however many names it has
	Seen       int      `json:"seen"`        // of those, found by a discovery other than the CMDB
	Coverage   float64  `json:"coverage"`    // Seen / CMDBAssets, 0 to 1
	NotInCMDB  []string `json:"not_in_cmdb"` // found, but the CMDB does not name them
	NotFound   []string `json:"not_found"`   // the CMDB names them, but no discovery found them
}

// Reconcile compares a source list with a CMDB export. Assets are matched by
// host name or bucket: a host the list names on any port, and a bucket at
// any prefix, count. An asset is a machine or bucket, not a name: a row's
// host name, FQDN and IP address are one asset, found if discovery found it
// by any of them, and a short name matches its fully qualified one
// (db01 and db01.corp.example.com). Sources the list has only because the
// CMDB named them do not count as found.
func Reconcile(cmdb []byte, name string, l *sources.List) (*Reconciliation, error) {
	imp, err := plan.Import(cmdb, plan.ImportOptions{Source: "import: " + name})
	if err != nil {
		return nil, err
	}
	// Assets: the host names and addresses of each row are one machine,
	// joined with other rows that share one; each bucket is one asset.
	parent := map[string]string{}
	var find func(string) string
	find = func(k string) string {
		for parent[k] != k {
			parent[k] = parent[parent[k]]
			k = parent[k]
		}
		return k
	}
	add := func(k string) {
		if _, ok := parent[k]; !ok {
			parent[k] = k
		}
	}
	for _, row := range imp.RowAssets {
		first := ""
		for _, p := range row {
			k := patternKey(p)
			if k == "" {
				continue
			}
			add(k)
			if !strings.HasPrefix(k, "host:") {
				continue // a bucket is an asset of its own
			}
			if first == "" {
				first = k
			} else if a, b := find(first), find(k); a != b {
				parent[b] = a
			}
		}
	}
	found := map[string]bool{}
	for _, s := range l.Sources {
		if onlyCMDB(s.FoundBy) {
			continue
		}
		if k := sourceKey(s); k != "" {
			found[k] = true
		}
	}
	// Short names index fully qualified ones, both ways.
	byShort := map[string][]string{}
	for k := range found {
		if s := shortName(k); s != "" {
			byShort[s] = append(byShort[s], k)
		}
	}
	matched := map[string]bool{} // found keys the CMDB names
	seenKey := func(k string) bool {
		hit := false
		if found[k] {
			matched[k] = true
			hit = true
		}
		if s := shortName(k); s != "" {
			for _, f := range byShort[s] {
				if sameHost(k, f) {
					matched[f] = true
					hit = true
				}
			}
		}
		return hit
	}
	assets := map[string][]string{} // root → keys
	for k := range parent {
		r := find(k)
		assets[r] = append(assets[r], k)
	}
	r := &Reconciliation{CMDBAssets: len(assets), NotInCMDB: []string{}, NotFound: []string{}}
	for _, keys := range assets {
		sort.Slice(keys, func(i, j int) bool {
			// Names before addresses, then shortest.
			ai, aj := isIPKey(keys[i]), isIPKey(keys[j])
			if ai != aj {
				return !ai
			}
			if len(keys[i]) != len(keys[j]) {
				return len(keys[i]) < len(keys[j])
			}
			return keys[i] < keys[j]
		})
		hit := false
		for _, k := range keys {
			if seenKey(k) {
				hit = true
			}
		}
		if hit {
			r.Seen++
			continue
		}
		entry := keys[0]
		if len(keys) > 1 {
			entry += " (also " + strings.Join(keys[1:], ", ") + ")"
		}
		r.NotFound = append(r.NotFound, entry)
	}
	for k := range found {
		if !matched[k] {
			r.NotInCMDB = append(r.NotInCMDB, k)
		}
	}
	sort.Strings(r.NotFound)
	sort.Strings(r.NotInCMDB)
	if r.CMDBAssets > 0 {
		r.Coverage = float64(r.Seen) / float64(r.CMDBAssets)
	}
	return r, nil
}

// shortName is the first label of a host key that is a name, or "".
func shortName(k string) string {
	h, ok := strings.CutPrefix(k, "host:")
	if !ok || net.ParseIP(h) != nil {
		return ""
	}
	s, _, _ := strings.Cut(h, ".")
	return s
}

func isIPKey(k string) bool {
	h, ok := strings.CutPrefix(k, "host:")
	return ok && net.ParseIP(h) != nil
}

// sameHost reports whether two host keys name one machine: equal, or one
// is the short name of the other.
func sameHost(a, b string) bool {
	a, b = strings.TrimPrefix(a, "host:"), strings.TrimPrefix(b, "host:")
	return a == b || strings.HasPrefix(a, b+".") || strings.HasPrefix(b, a+".")
}

func onlyCMDB(foundBy string) bool {
	for _, d := range strings.Split(foundBy, ",") {
		if d != "cmdb" {
			return false
		}
	}
	return true
}

// patternKey turns a CMDB pattern into host:NAME or bucket:NAME.
func patternKey(p string) string {
	if strings.ContainsAny(p, "*?") {
		return ""
	}
	if k, v, ok := strings.Cut(p, ":"); ok && (k == "host" || k == "bucket") && !strings.Contains(v, "/") {
		return k + ":" + strings.ToLower(v)
	}
	if u, err := url.Parse(p); err == nil && u.Host != "" {
		if u.Scheme == "s3" {
			return "bucket:" + strings.ToLower(u.Host)
		}
		return "host:" + strings.ToLower(u.Hostname())
	}
	return ""
}

// sourceKey turns a source into host:NAME or bucket:NAME, or "" for sources
// that are not a host or bucket (accounts, clusters, paths, logs).
func sourceKey(s sources.Source) string {
	switch s.Type {
	case sources.TypeS3:
		if u, err := url.Parse(s.Location); err == nil {
			return "bucket:" + strings.ToLower(u.Host)
		}
	case sources.TypeTLS, sources.TypeSSH, sources.TypePostgres, sources.TypeMySQL:
		loc := s.Location
		if !strings.Contains(loc, "://") {
			loc = "tls://" + loc
		}
		if u, err := url.Parse(loc); err == nil && u.Hostname() != "" {
			return "host:" + strings.ToLower(u.Hostname())
		}
	}
	return ""
}

// String is a short report, at most limit entries of each list.
func (r *Reconciliation) String(limit int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "CMDB assets (hosts and buckets): %d\n", r.CMDBAssets)
	fmt.Fprintf(&b, "Found by discovery: %d (coverage %.0f%%)\n", r.Seen, r.Coverage*100)
	list := func(title string, items []string) {
		fmt.Fprintf(&b, "%s: %d\n", title, len(items))
		for i, it := range items {
			if i == limit {
				fmt.Fprintf(&b, "  … and %d more (all of them with -o)\n", len(items)-limit)
				break
			}
			fmt.Fprintf(&b, "  %s\n", it)
		}
	}
	list("Found but not in the CMDB", r.NotInCMDB)
	list("In the CMDB but not found", r.NotFound)
	return b.String()
}
