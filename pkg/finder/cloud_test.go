package finder

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func token(context.Context) (string, error) { return "test-token", nil }

func jsonServer(t *testing.T, routes map[string]any) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			http.Error(w, "no token", 401)
			return
		}
		for prefix, body := range routes {
			if strings.HasPrefix(r.URL.Path, prefix) {
				if code, ok := body.(int); ok {
					http.Error(w, `{"error":{"code":"AuthorizationFailed"}}`, code)
					return
				}
				json.NewEncoder(w).Encode(body)
				return
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"value": []any{}})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestAzure(t *testing.T) {
	srv := jsonServer(t, map[string]any{
		"/providers/Microsoft.Management/managementGroups/corp/descendants": map[string]any{"value": []any{
			map[string]any{"name": "sub-a", "type": "Microsoft.Management/managementGroups/subscriptions"},
			map[string]any{"name": "child-mg", "type": "Microsoft.Management/managementGroups"},
		}},
		"/subscriptions/sub-a/providers/Microsoft.DBforPostgreSQL/flexibleServers": map[string]any{"value": []any{
			map[string]any{"name": "paydb", "properties": map[string]any{"fullyQualifiedDomainName": "paydb.postgres.database.azure.com"}},
		}},
		"/subscriptions/sub-a/providers/Microsoft.DBforMySQL/flexibleServers": 403,
		"/subscriptions/sub-a/providers/Microsoft.Web/sites": map[string]any{"value": []any{
			map[string]any{"name": "portal", "properties": map[string]any{"hostNames": []string{"portal.azurewebsites.net", "Portal.Example.com"}}},
		}},
		"/subscriptions/sub-a/providers/Microsoft.Storage/storageAccounts": map[string]any{"value": []any{map[string]any{"name": "s1"}, map[string]any{"name": "s2"}}},
		"/subscriptions/sub-a/providers/Microsoft.Network/applicationGateways": map[string]any{"value": []any{
			map[string]any{"name": "edge-gw", "properties": map[string]any{"frontendPorts": []any{
				map[string]any{"id": "/gw/edge-gw/frontendPorts/p8443", "properties": map[string]any{"port": 8443}},
			}, "httpListeners": []any{
				map[string]any{"name": "shop-https", "properties": map[string]any{"protocol": "Https", "hostName": "Shop.Example.com"}},
				map[string]any{"name": "multi", "properties": map[string]any{"protocol": "Https", "hostNames": []string{"a.example.com", "*.wild.example.com"}}},
				map[string]any{"name": "plain", "properties": map[string]any{"protocol": "Http", "hostName": "insecure.example.com"}},
				// Review HR-16: the listener's frontend port, by ID (case aside).
				map[string]any{"name": "alt", "properties": map[string]any{"protocol": "Https", "hostName": "alt.example.com", "frontendPort": map[string]any{"id": "/GW/edge-gw/frontendPorts/p8443"}}},
			}}},
		}},
	})
	f := New()
	if err := f.Azure(context.Background(), AzureOptions{ManagementGroup: "corp", Token: token, ARMBase: srv.URL}); err != nil {
		t.Fatal(err)
	}
	l := f.List("test")
	if err := l.Validate(); err != nil {
		t.Fatal(err)
	}
	got := byLocation(l)
	for _, want := range []string{"azure://sub-a", "postgres://paydb.postgres.database.azure.com:5432/", "tls://portal.azurewebsites.net:443", "tls://portal.example.com:443",
		"tls://shop.example.com:443", "tls://a.example.com:443", "tls://alt.example.com:8443"} {
		if _, ok := got[want]; !ok {
			t.Errorf("missing %s in %v", want, got)
		}
	}
	for _, not := range []string{"tls://insecure.example.com:443", "tls://*.wild.example.com:443"} {
		if _, ok := got[not]; ok {
			t.Errorf("listed %s (an HTTP or wildcard listener)", not)
		}
	}
	if gw := got["tls://shop.example.com:443"]; gw.Labels["listener"] != "shop-https" || gw.Labels["azure-resource"] != "edge-gw" {
		t.Errorf("gateway source labels: %v", gw.Labels)
	}
	if _, ok := got["azure://child-mg"]; ok {
		t.Error("a management group was listed as a subscription")
	}
	if !strings.Contains(strings.Join(f.Skipped(), "\n"), "Microsoft.DBforMySQL/flexibleServers: HTTP 403") {
		t.Errorf("skipped: %v", f.Skipped())
	}
	if !strings.Contains(strings.Join(f.Notes(), "\n"), "2 storage accounts") {
		t.Errorf("notes: %v", f.Notes())
	}
}

func TestAzureAllSubscriptions(t *testing.T) {
	srv := jsonServer(t, map[string]any{
		"/subscriptions": map[string]any{"value": []any{
			map[string]any{"subscriptionId": "on", "state": "Enabled"},
			map[string]any{"subscriptionId": "off", "state": "Disabled"},
		}},
	})
	// The more specific routes fall through to the default (no resources),
	// but "/subscriptions" also matches them: list subscriptions only.
	f := New()
	if err := f.Azure(context.Background(), AzureOptions{Token: token, ARMBase: srv.URL, Subscriptions: nil}); err != nil {
		t.Fatal(err)
	}
	got := byLocation(f.List("test"))
	if _, ok := got["azure://on"]; !ok {
		t.Errorf("enabled subscription missing: %v", got)
	}
	if _, ok := got["azure://off"]; ok {
		t.Error("a disabled subscription was listed")
	}
}

func TestGCP(t *testing.T) {
	srv := jsonServer(t, map[string]any{
		"/v3/projects:search": map[string]any{"projects": []any{map[string]any{"projectId": "pay-prod"}}},
		"/v1/projects/pay-prod/instances": map[string]any{"items": []any{
			map[string]any{"name": "pg", "databaseVersion": "POSTGRES_15", "ipAddresses": []any{map[string]any{"ipAddress": "10.2.0.5", "type": "PRIVATE"}, map[string]any{"ipAddress": "34.1.2.3", "type": "PRIMARY"}}},
			map[string]any{"name": "ms", "databaseVersion": "SQLSERVER_2019_STANDARD", "ipAddresses": []any{map[string]any{"ipAddress": "10.2.0.6"}}},
		}},
		"/storage/v1/b": map[string]any{"items": []any{map[string]any{"name": "b1"}}},
	})
	f := New()
	err := f.GCP(context.Background(), GCPOptions{Parent: "organizations/123", Token: token, ResourceManagerBase: srv.URL, SQLBase: srv.URL, StorageBase: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	got := byLocation(f.List("test"))
	for _, want := range []string{"gcp://pay-prod", "postgres://34.1.2.3:5432/"} {
		if _, ok := got[want]; !ok {
			t.Errorf("missing %s in %v", want, got)
		}
	}
	notes := strings.Join(f.Notes(), "\n")
	if !strings.Contains(notes, "1 Cloud SQL instances of other engines") || !strings.Contains(notes, "1 Cloud Storage buckets") {
		t.Errorf("notes: %s", notes)
	}
}
