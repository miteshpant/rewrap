// SPDX-License-Identifier: FSL-1.1-ALv2

package finder

import (
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/miteshpant/rewrap/pkg/plan"
	"github.com/miteshpant/rewrap/pkg/sources"
)

// Reconciliation compares what discovery found with what a CMDB says.
type Reconciliation struct {
	CMDBAssets int      `json:"cmdb_assets"` // hosts and buckets the CMDB names
	Seen       int      `json:"seen"`        // of those, found by a discovery other than the CMDB
	Coverage   float64  `json:"coverage"`    // Seen / CMDBAssets, 0 to 1
	NotInCMDB  []string `json:"not_in_cmdb"` // found, but the CMDB does not name them
	NotFound   []string `json:"not_found"`   // the CMDB names them, but no discovery found them
}

// Reconcile compares a source list with a CMDB export. Assets are matched by
// host name or bucket: a host the list names on any port, and a bucket at
// any prefix, count. Sources the list has only because the CMDB named them
// do not count as found.
func Reconcile(cmdb []byte, name string, l *sources.List) (*Reconciliation, error) {
	imp, err := plan.Import(cmdb, plan.ImportOptions{Source: "import: " + name})
	if err != nil {
		return nil, err
	}
	inCMDB := map[string]bool{}
	for _, sys := range imp.Systems {
		for _, p := range sys.Patterns {
			if k := patternKey(p); k != "" {
				inCMDB[k] = true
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
	r := &Reconciliation{CMDBAssets: len(inCMDB), NotInCMDB: []string{}, NotFound: []string{}}
	for k := range inCMDB {
		if found[k] {
			r.Seen++
		} else {
			r.NotFound = append(r.NotFound, k)
		}
	}
	for k := range found {
		if !inCMDB[k] {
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
