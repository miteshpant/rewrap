// SPDX-License-Identifier: FSL-1.1-ALv2

package finder

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/k8sscan"
	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/pkg/sources"
)

// FromScan adds leads from earlier scan results (JSON from rewrap scan or
// rewrap k8s): the host names a certificate was issued for, and the hosts
// a Kubernetes Ingress serves over TLS, are servers that exist, so each
// becomes a TLS endpoint on port 443. A scan that finds more feeds the
// next discovery, and the estate is uncovered step by step.
func (f *Finder) FromScan(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var res scan.Result
	if err := json.Unmarshal(b, &res); err != nil {
		return fmt.Errorf("scan result %s: %w", path, err)
	}
	wild := 0
	for _, fi := range res.Findings {
		// A certificate's names, and the hosts a Kubernetes Ingress serves
		// over TLS (from rewrap k8s): endpoints clients reach, which the
		// cluster scan reads only as configuration.
		names := fi.Labels["dns_names"]
		if fi.Format == k8sscan.FormatIngressTLS {
			names += "," + fi.Labels["hosts"]
		}
		for _, n := range strings.Split(names, ",") {
			n = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), ".")
			switch {
			case n == "":
			case strings.Contains(n, "*"):
				wild++
			default:
				f.Add(sources.Source{Type: sources.TypeTLS, Location: "tls://" + net.JoinHostPort(n, "443"), FoundBy: "scan-lead",
					Labels: map[string]string{"lead-from": trimLabel(fi.Location)}})
			}
		}
	}
	if wild > 0 {
		f.Note(fmt.Sprintf("scan %s: %d wildcard certificate names left out", path, wild))
	}
	return nil
}

func trimLabel(s string) string {
	if len(s) > 256 {
		return s[:253] + "…"
	}
	return s
}

// CTOptions tune a certificate transparency search.
type CTOptions struct {
	Base   string // a crt.sh-compatible search (default https://crt.sh)
	Client *http.Client
	Max    int // names per domain (default 10,000)
}

// CTLog searches public certificate transparency logs for every certificate
// issued for a domain and its subdomains, and adds each name as a TLS
// endpoint on port 443: public servers nobody listed. Only the search
// service is contacted, never the servers.
func (f *Finder) CTLog(ctx context.Context, domains []string, o CTOptions) error {
	if o.Base == "" {
		o.Base = "https://crt.sh"
	}
	if o.Client == nil {
		o.Client = &http.Client{Timeout: 60 * time.Second}
	}
	if o.Max <= 0 {
		o.Max = 10000
	}
	for _, d := range domains {
		d = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(d)), "*.")
		if d == "" || strings.ContainsAny(d, "/?%# ") {
			return fmt.Errorf("ct-log: %q is not a domain", d)
		}
		u := o.Base + "/?q=" + url.QueryEscape("%."+d) + "&output=json"
		req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
		if err != nil {
			return err
		}
		resp, err := o.Client.Do(req)
		if err != nil {
			f.Skip(fmt.Sprintf("ct-log %s: %v", d, err))
			continue
		}
		var entries []struct {
			NameValue  string `json:"name_value"`
			CommonName string `json:"common_name"`
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(&entries)
		resp.Body.Close()
		if resp.StatusCode != 200 || err != nil {
			f.Skip(fmt.Sprintf("ct-log %s: HTTP %d %v", d, resp.StatusCode, err))
			continue
		}
		seen, wild := map[string]bool{}, 0
		for _, e := range entries {
			for _, n := range strings.Split(e.NameValue+"\n"+e.CommonName, "\n") {
				n = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), ".")
				if n == "" || seen[n] || !(n == d || strings.HasSuffix(n, "."+d)) {
					continue
				}
				seen[n] = true
				if strings.Contains(n, "*") {
					wild++
					continue
				}
				if len(seen) > o.Max {
					f.Note(fmt.Sprintf("ct-log %s: stopped at %d names", d, o.Max))
					break
				}
				f.Add(sources.Source{Type: sources.TypeTLS, Location: "tls://" + net.JoinHostPort(n, "443"), FoundBy: "ct-log", Labels: map[string]string{"domain": d}})
			}
		}
		if wild > 0 {
			f.Note(fmt.Sprintf("ct-log %s: %d wildcard names left out", d, wild))
		}
	}
	return nil
}
