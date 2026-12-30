package finder

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miteshpant/rewrap/pkg/sources"
)

func TestCTLog(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("q") != "%.example.com" || r.URL.Query().Get("output") != "json" {
			http.Error(w, "bad query", 400)
			return
		}
		w.Write([]byte(`[{"name_value":"shop.example.com\n*.example.com","common_name":"shop.example.com"},
		  {"name_value":"VPN.example.com.","common_name":"vpn.example.com"},
		  {"name_value":"other.test","common_name":"other.test"}]`))
	}))
	defer srv.Close()
	f := New()
	if err := f.CTLog(context.Background(), []string{"example.com"}, CTOptions{Base: srv.URL}); err != nil {
		t.Fatal(err)
	}
	got := byLocation(f.List("test"))
	if len(got) != 2 || got["tls://shop.example.com:443"].FoundBy != "ct-log" || got["tls://vpn.example.com:443"].Labels["domain"] != "example.com" {
		t.Fatalf("%v", got)
	}
	if !strings.Contains(strings.Join(f.Notes(), "\n"), "1 wildcard names") {
		t.Errorf("notes: %v", f.Notes())
	}
	if err := f.CTLog(context.Background(), []string{"bad/domain"}, CTOptions{Base: srv.URL}); err == nil {
		t.Error("a bad domain was accepted")
	}
}

func TestFromScan(t *testing.T) {
	p := filepath.Join(t.TempDir(), "scan.json")
	os.WriteFile(p, []byte(`{"findings":[{"location":"/etc/ssl/site.pem","labels":{"dns_names":"www.example.com,*.example.com,api.example.com"}},{"location":"x"}]}`), 0o644)
	f := New()
	if err := f.FromScan(p); err != nil {
		t.Fatal(err)
	}
	got := byLocation(f.List("test"))
	if s := got["tls://api.example.com:443"]; s.FoundBy != "scan-lead" || s.Labels["lead-from"] != "/etc/ssl/site.pem" {
		t.Fatalf("%v", got)
	}
	if len(got) != 2 {
		t.Errorf("%v", got)
	}
}

// Phase H5: the hosts a Kubernetes Ingress serves over TLS (rewrap k8s)
// become TLS endpoints, so pqcheck and the scanner test what clients get.
func TestFromScanIngressHosts(t *testing.T) {
	p := filepath.Join(t.TempDir(), "k8s.json")
	os.WriteFile(p, []byte(`{"findings":[
		{"location":"k8s://prod/shop/ingress/web","format":"Kubernetes Ingress TLS","labels":{"hosts":"Shop.Example.com,*.cdn.example.com","secret":"web-tls"}},
		{"location":"k8s://prod/shop/ingress/old","format":"Kubernetes Ingress without TLS","labels":{"hosts":"plain.example.com"}}]}`), 0o644)
	f := New()
	if err := f.FromScan(p); err != nil {
		t.Fatal(err)
	}
	got := byLocation(f.List("test"))
	if s := got["tls://shop.example.com:443"]; s.FoundBy != "scan-lead" || s.Labels["lead-from"] != "k8s://prod/shop/ingress/web" || len(got) != 1 {
		t.Fatalf("%v", got)
	}
}

func TestReconcile(t *testing.T) {
	cmdb := []byte("Application,Owner,Host name,S3 bucket\nPay,Ana,pay.example.com,pay-archive\nHR,Tom,hr.example.com,\nLake,Li,,lake-raw\n")
	l := &sources.List{Version: 1, Sources: []sources.Source{
		{Type: "tls", Location: "tls://pay.example.com:443", FoundBy: "cmdb,traffic"},
		{Type: "tls", Location: "tls://hr.example.com:443", FoundBy: "cmdb"}, // only the CMDB: not found
		{Type: "s3", Location: "s3://pay-archive/2026/", FoundBy: "aws"},
		{Type: "tls", Location: "tls://shadow.example.com:8443", FoundBy: "traffic"},
		{Type: "aws", Location: "aws://1/eu-west-1", FoundBy: "aws"},
	}}
	r, err := Reconcile(cmdb, "cmdb.csv", l)
	if err != nil {
		t.Fatal(err)
	}
	if r.CMDBAssets != 4 || r.Seen != 2 || r.Coverage != 0.5 {
		t.Fatalf("%+v", r)
	}
	if strings.Join(r.NotInCMDB, ",") != "host:shadow.example.com" || strings.Join(r.NotFound, ",") != "bucket:lake-raw,host:hr.example.com" {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(r.String(10), "coverage 50%") {
		t.Error(r.String(10))
	}
}

// A machine the CMDB lists by host name, FQDN and IP address is one asset,
// found when discovery finds it by any of them (a short name matching its
// fully qualified one).
func TestReconcileCountsAssetsNotNames(t *testing.T) {
	cmdb := []byte("Application,Host name,FQDN,IP address\nPay,db01,db01.corp.example.com,10.0.0.5\nPay,db02,db02.corp.example.com,10.0.0.6\nHR,hr01,,10.0.0.7\nHR,hr01,,\n")
	l := &sources.List{Version: 1, Sources: []sources.Source{
		{Type: "tls", Location: "tls://10.0.0.5:443", FoundBy: "range"},
		{Type: "tls", Location: "tls://hr01.corp.example.com:443", FoundBy: "traffic"},
		{Type: "tls", Location: "tls://db0.corp.example.com:443", FoundBy: "traffic"},
	}}
	r, err := Reconcile(cmdb, "cmdb.csv", l)
	if err != nil {
		t.Fatal(err)
	}
	if r.CMDBAssets != 3 || r.Seen != 2 || len(r.NotFound) != 1 || !strings.HasPrefix(r.NotFound[0], "host:db02") {
		t.Fatalf("%+v", r)
	}
	if strings.Join(r.NotInCMDB, ",") != "host:db0.corp.example.com" {
		t.Fatalf("not in CMDB: %v", r.NotInCMDB)
	}
}

// No agent may be called "unassigned" (its list would be overwritten by the
// sources no agent reaches), and names that differ only in case would be
// one file on macOS and Windows.
func TestReadAgentsRefusesNamesThatCollide(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"unassigned": `{"agents": [{"name": "unassigned", "types": ["path"]}]}`,
		"Unassigned": `{"agents": [{"name": "UNASSIGNED", "types": ["path"]}]}`,
		"case":       `{"agents": [{"name": "dc-east", "types": ["path"]}, {"name": "DC-East", "types": ["tls"]}]}`,
	} {
		p := filepath.Join(dir, name+".json")
		os.WriteFile(p, []byte(body), 0o644)
		if _, err := ReadAgents(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Discovery never repeats a password, and says when two records name
// different owners for one place instead of silently keeping the first.
func TestDiscoverRedactsAndReportsConflicts(t *testing.T) {
	f := New()
	f.Add(sources.Source{Type: "mysql", Location: "postgres://admin:hunter2@db01/pay?sslpassword=s3cret", FoundBy: "cmdb"})
	f.Add(sources.Source{Type: "postgres", Location: "postgres://admin:hunter2@db01:bad/pay", FoundBy: "cmdb"})
	for _, m := range append(f.Skipped(), f.Notes()...) {
		if strings.Contains(m, "hunter2") || strings.Contains(m, "s3cret") {
			t.Fatalf("password repeated: %s", m)
		}
	}
	if len(f.Skipped()) != 2 {
		t.Fatalf("skipped: %v", f.Skipped())
	}
	cmdb := []byte("Application,Owner,Host name,Database\nPayments,Priya,db01,postgres://app:hunter2@db01/pay\nBilling,Tom,db01,\n")
	if err := f.CMDB(cmdb, "cmdb.csv", []HostPort{{"tls", 443}}); err != nil {
		t.Fatal(err)
	}
	notes := strings.Join(f.Notes(), "\n")
	if !strings.Contains(notes, "Payments") || !strings.Contains(notes, "Billing") {
		t.Fatalf("conflicting owners not reported: %q", notes)
	}
	for _, s := range f.List("t").Sources {
		if strings.Contains(s.Location, "hunter2") {
			t.Fatalf("password kept: %s", s.Location)
		}
	}
	for _, m := range append(f.Skipped(), f.Notes()...) {
		if strings.Contains(m, "hunter2") {
			t.Fatalf("password repeated: %s", m)
		}
	}
}
