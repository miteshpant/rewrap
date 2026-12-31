// SPDX-License-Identifier: FSL-1.1-ALv2

package finder

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/miteshpant/rewrap/pkg/cloudauth"
	"github.com/miteshpant/rewrap/pkg/sources"
)

// AzureOptions select what Azure discovery covers. Token is an Azure
// Resource Manager token (cloudauth.AzureManagementToken by default).
type AzureOptions struct {
	ManagementGroup string   // only the subscriptions under it (default: every subscription the identity can read)
	Subscriptions   []string // only these
	Token           func(context.Context) (string, error)
	ARMBase         string // default https://management.azure.com
	Client          *http.Client
}

// AzurePermissions is the access Azure discovery needs.
const AzurePermissions = "Reader on the subscriptions (or on the management group named), which covers Microsoft.Resources/subscriptions/read, Microsoft.Management/managementGroups/descendants/read, and read on PostgreSQL and MySQL flexible servers, web apps and storage accounts"

// Azure adds an azure source per subscription (the scanner reads its Key
// Vaults and Application Gateways), every PostgreSQL and MySQL flexible
// server, and the host names of every web app. Storage accounts are counted
// in a note: Azure Blob is not scanned yet.
func (f *Finder) Azure(ctx context.Context, o AzureOptions) error {
	if o.Token == nil {
		o.Token = cloudauth.AzureManagementToken
	}
	if o.ARMBase == "" {
		o.ARMBase = "https://management.azure.com"
	}
	get := func(u string, out any) error { return cloudauth.GetJSON(ctx, o.Client, u, o.Token, out) }
	subs := o.Subscriptions
	if len(subs) == 0 {
		var err error
		if subs, err = azureSubscriptions(get, o); err != nil {
			return fmt.Errorf("azure: list subscriptions: %w", err)
		}
	}
	if len(subs) == 0 {
		f.Skip("azure: the identity can read no subscriptions")
	}
	for _, sub := range subs {
		labels := func() map[string]string { return map[string]string{"subscription": sub} }
		f.Add(sources.Source{Type: sources.TypeAzure, Location: "azure://" + sub, FoundBy: "azure", Labels: labels()})
		base := o.ARMBase + "/subscriptions/" + url.PathEscape(sub) + "/providers/"
		fail := func(what string, err error) { f.Skip(fmt.Sprintf("azure subscription %s: %s: %v", sub, what, err)) }
		for _, db := range []struct{ provider, version, typ string }{
			{"Microsoft.DBforPostgreSQL/flexibleServers", "2022-12-01", sources.TypePostgres},
			{"Microsoft.DBforMySQL/flexibleServers", "2023-06-30", sources.TypeMySQL},
		} {
			err := azurePages(get, base+db.provider+"?api-version="+db.version, func(r azureResource) {
				if h := r.Properties.FullyQualifiedDomainName; h != "" {
					port := "5432"
					if db.typ == sources.TypeMySQL {
						port = "3306"
					}
					l := labels()
					l["azure-resource"] = r.Name
					f.Add(sources.Source{Type: db.typ, Location: db.typ + "://" + net.JoinHostPort(h, port) + "/", FoundBy: "azure", Labels: l})
				}
			})
			if err != nil {
				fail("list "+db.provider, err)
			}
		}
		err := azurePages(get, base+"Microsoft.Web/sites?api-version=2022-03-01", func(r azureResource) {
			hosts := r.Properties.HostNames
			if len(hosts) == 0 && r.Properties.DefaultHostName != "" {
				hosts = []string{r.Properties.DefaultHostName}
			}
			for _, h := range hosts {
				l := labels()
				l["azure-resource"] = r.Name
				f.Add(sources.Source{Type: sources.TypeTLS, Location: "tls://" + net.JoinHostPort(strings.ToLower(h), "443"), FoundBy: "azure", Labels: l})
			}
		})
		if err != nil {
			fail("list web apps", err)
		}
		// Application Gateways: each HTTPS listener's host names, the
		// endpoints clients reach, so the scanner and pqcheck test what
		// they negotiate rather than only the configured TLS policy.
		err = azurePages(get, base+"Microsoft.Network/applicationGateways?api-version=2023-09-01", func(r azureResource) {
			// A listener names its frontend port by ID; the gateway's
			// frontendPorts give the number (review HR-16).
			ports := map[string]int{}
			for _, fp := range r.Properties.FrontendPorts {
				ports[strings.ToLower(fp.ID)] = fp.Properties.Port
			}
			for _, li := range r.Properties.HTTPListeners {
				port := ports[strings.ToLower(li.Properties.FrontendPort.ID)]
				if port < 1 || port > 65535 {
					port = 443
				}
				if !strings.EqualFold(li.Properties.Protocol, "Https") {
					continue
				}
				hosts := li.Properties.HostNames
				if li.Properties.HostName != "" {
					hosts = append(hosts, li.Properties.HostName)
				}
				for _, h := range hosts {
					if h == "" || strings.Contains(h, "*") {
						continue // a wildcard listener names no host to test
					}
					l := labels()
					l["azure-resource"] = r.Name
					l["listener"] = li.Name
					f.Add(sources.Source{Type: sources.TypeTLS, Location: "tls://" + net.JoinHostPort(strings.ToLower(h), strconv.Itoa(port)), FoundBy: "azure", Labels: l})
				}
			}
		})
		if err != nil {
			fail("list application gateways", err)
		}
		storage := 0
		if err := azurePages(get, base+"Microsoft.Storage/storageAccounts?api-version=2023-01-01", func(azureResource) { storage++ }); err != nil {
			fail("list storage accounts", err)
		}
		if storage > 0 {
			f.Note(fmt.Sprintf("azure subscription %s: %d storage accounts not listed (Azure Blob is not scanned yet)", sub, storage))
		}
	}
	return nil
}

type azureResource struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Type       string `json:"type"`
	Properties struct {
		FullyQualifiedDomainName string   `json:"fullyQualifiedDomainName"`
		DefaultHostName          string   `json:"defaultHostName"`
		HostNames                []string `json:"hostNames"`
		// Application Gateway listeners: the host names served over HTTPS.
		HTTPListeners []struct {
			Name       string `json:"name"`
			Properties struct {
				Protocol     string   `json:"protocol"`
				HostName     string   `json:"hostName"`
				HostNames    []string `json:"hostNames"`
				FrontendPort struct {
					ID string `json:"id"`
				} `json:"frontendPort"`
			} `json:"properties"`
		} `json:"httpListeners"`
		FrontendPorts []struct {
			ID         string `json:"id"`
			Properties struct {
				Port int `json:"port"`
			} `json:"properties"`
		} `json:"frontendPorts"`
	} `json:"properties"`
}

// azurePages follows nextLink, at most 1,000 pages.
func azurePages(get func(string, any) error, u string, each func(azureResource)) error {
	for i := 0; u != "" && i < 1000; i++ {
		var page struct {
			Value    []azureResource `json:"value"`
			NextLink string          `json:"nextLink"`
		}
		if err := get(u, &page); err != nil {
			return err
		}
		for _, r := range page.Value {
			each(r)
		}
		u = page.NextLink
	}
	return nil
}

func azureSubscriptions(get func(string, any) error, o AzureOptions) ([]string, error) {
	var subs []string
	if o.ManagementGroup != "" {
		err := azurePages(get, o.ARMBase+"/providers/Microsoft.Management/managementGroups/"+url.PathEscape(o.ManagementGroup)+"/descendants?api-version=2021-04-01", func(r azureResource) {
			if strings.EqualFold(r.Type, "Microsoft.Management/managementGroups/subscriptions") || strings.HasSuffix(strings.ToLower(r.Type), "/subscriptions") {
				subs = append(subs, r.Name)
			}
		})
		return subs, err
	}
	u := o.ARMBase + "/subscriptions?api-version=2022-12-01"
	for i := 0; u != "" && i < 1000; i++ {
		var page struct {
			Value []struct {
				SubscriptionID string `json:"subscriptionId"`
				State          string `json:"state"`
			} `json:"value"`
			NextLink string `json:"nextLink"`
		}
		if err := get(u, &page); err != nil {
			return nil, err
		}
		for _, s := range page.Value {
			if s.State == "" || strings.EqualFold(s.State, "Enabled") {
				subs = append(subs, s.SubscriptionID)
			}
		}
		u = page.NextLink
	}
	return subs, nil
}
