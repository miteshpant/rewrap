//go:build !rewrap_remediator && !rewrap_finder

package main

import (
	"context"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/cloudauth"
	"github.com/miteshpant/rewrap/pkg/cloudscan"
	"github.com/miteshpant/rewrap/pkg/k8sscan"
	"github.com/miteshpant/rewrap/pkg/netscan"
	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/pkg/sources"
	"github.com/miteshpant/rewrap/pkg/store"
)

// otherCommand names the command that scans a source type scan --sources
// does not handle yet.
var otherCommand = map[string]string{
	sources.TypeImage:   "libs",
	sources.TypeWindows: "windows",
}

// scanSources scans every source in a source list (spec/SOURCES-v1.md) and
// returns one result. Findings carry the source's id and system as labels.
// A source that is not scanned is reported as an error, so the result is
// never mistaken for a complete one.
func scanSources(ctx context.Context, path string, opts scan.Options, workers, maxObjects int, minRisk algo.Risk) (*scan.Result, error) {
	l, err := sources.ReadFile(path)
	if err != nil {
		return nil, err
	}
	all := scan.NewResult("sources:"+filepath.Base(path), opts)
	var endpoints []string
	byEndpoint := map[string]sources.Source{}
	for _, s := range l.Sources {
		name := s.Location
		if s.ID != "" {
			name = s.ID + " (" + s.Location + ")"
		}
		switch s.Type {
		case sources.TypeTLS, sources.TypeSSH:
			loc := s.Location
			if !strings.Contains(loc, "://") {
				loc = "tls://" + loc
			}
			if s.Credential != "" {
				all.AddError(name + ": not scanned: endpoint scans need no credential; remove it")
				continue
			}
			endpoints = append(endpoints, loc)
			byEndpoint[loc] = s
		case sources.TypePath, sources.TypeRepo, sources.TypeS3, sources.TypePostgres, sources.TypeMySQL:
			loc, secret, err := withCredential(s)
			if err != nil {
				all.AddError(name + ": not scanned: " + err.Error())
				continue
			}
			r, err := scanStore(ctx, loc, opts, workers, maxObjects, minRisk)
			if err != nil {
				if !store.IsDatabase(loc) {
					all.AddError(name + ": " + redactSecret(err.Error(), secret))
					continue
				}
				// The columns could not be read (often: no credential yet),
				// but the connection's TLS needs none.
				r = scan.NewResult(loc, opts)
				r.AddError(redactSecret(err.Error(), secret))
				netscan.AddDatabaseTLS(ctx, r, loc, opts)
				r.Finish()
			}
			merge(all, r, s, secret)
		case sources.TypeLogs:
			r, err := netscan.ImportLogs([]string{s.Location}, opts)
			if err != nil {
				all.AddError(name + ": " + err.Error())
				continue
			}
			merge(all, r, s, "")
		case sources.TypeAWS:
			if s.Credential != "" {
				all.AddError(name + ": not scanned: AWS sources use the AWS credential chain, or the role-arn label; remove credential")
				continue
			}
			_, region, _ := strings.Cut(strings.TrimPrefix(s.Location, "aws://"), "/")
			if region == "" {
				all.AddError(name + ": not scanned: an aws source is aws://<account>/<region>")
				continue
			}
			regs, err := cloudscan.NewAWSWithRole(ctx, []string{region}, s.Labels["role-arn"])
			if err != nil {
				all.AddError(name + ": " + err.Error())
				continue
			}
			merge(all, cloudscan.ScanAWS(ctx, regs, opts), s, "")
		case sources.TypeAzure:
			merge(all, cloudscan.ScanAzure(ctx, cloudscan.AzureConfig{Subscriptions: []string{strings.TrimPrefix(s.Location, "azure://")},
				ARMToken: cloudauth.AzureManagementToken, VaultToken: cloudauth.AzureDefaultToken}, opts), s, "")
		case sources.TypeGCP:
			merge(all, cloudscan.ScanGCP(ctx, cloudscan.GCPConfig{Projects: []string{strings.TrimPrefix(s.Location, "gcp://")},
				Token: cloudauth.GCPDefaultToken}, opts), s, "")
		case sources.TypeK8s:
			if s.Credential != "" {
				all.AddError(name + ": not scanned: Kubernetes sources use the kubeconfig's own credentials; remove credential")
				continue
			}
			cfg, err := loadK8s(ctx, false, s.Labels["kubeconfig"], strings.TrimPrefix(s.Location, "k8s://"))
			if err != nil {
				all.AddError(name + ": " + err.Error())
				continue
			}
			merge(all, k8sscan.Scan(ctx, cfg, k8sscan.Options{Options: opts}), s, "")
		default:
			all.AddError(fmt.Sprintf("%s: not scanned: %s sources are scanned with `%s %s` for now", name, s.Type, progName, otherCommand[s.Type]))
		}
	}
	if len(endpoints) > 0 {
		r := netscan.Scan(ctx, endpoints, opts, workers)
		for i := range r.Findings {
			label(&r.Findings[i], byEndpoint[r.Findings[i].Location])
		}
		merge(all, r, sources.Source{}, "")
	}
	all.Finish()
	return all, nil
}

func scanStore(ctx context.Context, loc string, opts scan.Options, workers, maxObjects int, minRisk algo.Risk) (*scan.Result, error) {
	st, err := store.Open(ctx, loc)
	if err != nil {
		return nil, err
	}
	r, err := scan.Run(ctx, st, scan.RunOptions{Options: opts, Workers: workers, MaxObjects: maxObjects, MinRisk: minRisk})
	if err != nil {
		return nil, err
	}
	if store.IsDatabase(loc) {
		netscan.AddDatabaseTLS(ctx, r, loc, opts)
	}
	return r, nil
}

// withCredential returns the location to open, with the password a
// postgres or mysql source's credential names. The source list itself never
// holds it; the secret is returned so it can be kept out of every message.
func withCredential(s sources.Source) (loc, secret string, err error) {
	if s.Credential == "" {
		return s.Location, "", nil
	}
	if s.Type != sources.TypePostgres && s.Type != sources.TypeMySQL {
		return "", "", fmt.Errorf("credential references are used for postgres and mysql sources only; %s sources use the platform's own credentials", s.Type)
	}
	secret, err = sources.Resolve(s.Credential)
	if err != nil {
		return "", "", err
	}
	u, err := url.Parse(s.Location)
	if err != nil || u.User == nil || u.User.Username() == "" {
		return "", "", fmt.Errorf("a credential needs a user name in the location (postgres://user@host/db)")
	}
	u.User = url.UserPassword(u.User.Username(), secret)
	return u.String(), secret, nil
}

func redactSecret(msg, secret string) string {
	if secret == "" {
		return msg
	}
	msg = strings.ReplaceAll(msg, url.QueryEscape(secret), "REDACTED")
	msg = strings.ReplaceAll(msg, url.PathEscape(secret), "REDACTED")
	return strings.ReplaceAll(msg, secret, "REDACTED")
}

func label(f *scan.Finding, s sources.Source) {
	if f.Labels == nil {
		f.Labels = map[string]string{}
	}
	if s.ID != "" && f.Labels["source_id"] == "" {
		f.Labels["source_id"] = s.ID
	}
	if s.System != "" && f.Labels["system"] == "" {
		f.Labels["system"] = s.System
	}
}

// merge adds a finished result to the combined one.
func merge(dst, src *scan.Result, s sources.Source, secret string) {
	d, o := &dst.Summary, src.Summary
	d.Objects += o.Objects
	d.Bytes += o.Bytes
	d.Findings += o.Findings
	d.QuantumVulnerable += o.QuantumVulnerable
	for k, v := range o.ByRisk {
		d.ByRisk[k] += v
	}
	for k, v := range o.ByFormat {
		d.ByFormat[k] += v
	}
	for k, v := range o.ByMigrate {
		d.ByMigrate[k] += v
	}
	for k, v := range o.ByStorageSSE {
		d.ByStorageSSE[k] += v
	}
	for _, f := range src.Findings {
		if s.ID != "" || s.System != "" {
			label(&f, s)
		}
		f.Location = redactSecret(f.Location, secret)
		dst.Findings = append(dst.Findings, f)
	}
	d.Errors += o.Errors - len(src.ErrorList)
	for _, e := range src.ErrorList {
		dst.AddError(redactSecret(e, secret))
	}
	dst.Truncated = dst.Truncated || src.Truncated
}
