// SPDX-License-Identifier: FSL-1.1-ALv2

package finder

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/miteshpant/rewrap/pkg/cloudauth"
	"github.com/miteshpant/rewrap/pkg/sources"
)

// GCPOptions select what Google Cloud discovery covers.
type GCPOptions struct {
	Parent   string   // organizations/ID or folders/ID (default: every project the identity can read)
	Projects []string // only these
	Token    func(context.Context) (string, error)
	// API bases, for tests.
	ResourceManagerBase, SQLBase, StorageBase string
	Client                                    *http.Client
}

// GCPPermissions is the access Google Cloud discovery needs.
const GCPPermissions = "resourcemanager.projects.list (roles/browser on the organization or folder), cloudsql.instances.list (roles/cloudsql.viewer), storage.buckets.list (roles/storage.objectViewer or a custom role)"

// GCP adds a gcp source per active project (the scanner reads its Cloud
// KMS keys and load balancer SSL policies) and every Cloud SQL PostgreSQL
// or MySQL instance's address. Cloud Storage buckets are counted in a note:
// Google Cloud Storage is not scanned yet.
func (f *Finder) GCP(ctx context.Context, o GCPOptions) error {
	if o.Token == nil {
		o.Token = cloudauth.GCPDefaultToken
	}
	if o.ResourceManagerBase == "" {
		o.ResourceManagerBase = "https://cloudresourcemanager.googleapis.com"
	}
	if o.SQLBase == "" {
		o.SQLBase = "https://sqladmin.googleapis.com"
	}
	if o.StorageBase == "" {
		o.StorageBase = "https://storage.googleapis.com"
	}
	get := func(u string, out any) error { return cloudauth.GetJSON(ctx, o.Client, u, o.Token, out) }
	projects := o.Projects
	if len(projects) == 0 {
		q := "state:ACTIVE"
		if o.Parent != "" {
			q = "parent:" + o.Parent + " " + q
		}
		u := o.ResourceManagerBase + "/v3/projects:search?query=" + url.QueryEscape(q)
		for i := 0; i < 1000; i++ {
			var page struct {
				Projects []struct {
					ProjectID string `json:"projectId"`
				} `json:"projects"`
				NextPageToken string `json:"nextPageToken"`
			}
			if err := get(u, &page); err != nil {
				return fmt.Errorf("gcp: list projects: %w", err)
			}
			for _, p := range page.Projects {
				projects = append(projects, p.ProjectID)
			}
			if page.NextPageToken == "" {
				break
			}
			u = o.ResourceManagerBase + "/v3/projects:search?query=" + url.QueryEscape(q) + "&pageToken=" + url.QueryEscape(page.NextPageToken)
		}
	}
	if len(projects) == 0 {
		f.Skip("gcp: the identity can read no projects")
	}
	for _, p := range projects {
		labels := func() map[string]string { return map[string]string{"project": p} }
		f.Add(sources.Source{Type: sources.TypeGCP, Location: "gcp://" + p, FoundBy: "gcp", Labels: labels()})
		var sql struct {
			Items []struct {
				Name            string `json:"name"`
				DatabaseVersion string `json:"databaseVersion"`
				IPAddresses     []struct {
					IPAddress string `json:"ipAddress"`
					Type      string `json:"type"`
				} `json:"ipAddresses"`
			} `json:"items"`
		}
		if err := get(o.SQLBase+"/v1/projects/"+url.PathEscape(p)+"/instances", &sql); err != nil {
			f.Skip(fmt.Sprintf("gcp project %s: list Cloud SQL instances: %v", p, err))
		}
		other := 0
		for _, in := range sql.Items {
			typ, port := "", ""
			switch v := strings.ToUpper(in.DatabaseVersion); {
			case strings.HasPrefix(v, "POSTGRES"):
				typ, port = sources.TypePostgres, "5432"
			case strings.HasPrefix(v, "MYSQL"):
				typ, port = sources.TypeMySQL, "3306"
			}
			addr := ""
			for _, ip := range in.IPAddresses {
				if addr == "" || ip.Type == "PRIMARY" {
					addr = ip.IPAddress
				}
			}
			if typ == "" || addr == "" {
				other++
				continue
			}
			l := labels()
			l["gcp-resource"] = in.Name
			f.Add(sources.Source{Type: typ, Location: typ + "://" + net.JoinHostPort(addr, port) + "/", FoundBy: "gcp", Labels: l})
		}
		if other > 0 {
			f.Note(fmt.Sprintf("gcp project %s: %d Cloud SQL instances of other engines or without an address", p, other))
		}
		var buckets struct {
			Items []struct{} `json:"items"`
		}
		if err := get(o.StorageBase+"/storage/v1/b?project="+url.QueryEscape(p), &buckets); err == nil && len(buckets.Items) > 0 {
			f.Note(fmt.Sprintf("gcp project %s: %d Cloud Storage buckets not listed (Google Cloud Storage is not scanned yet)", p, len(buckets.Items)))
		}
	}
	return nil
}
