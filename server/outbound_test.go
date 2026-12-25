// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/miteshpant/rewrap/server/servertest"
)

func TestPublicIP(t *testing.T) {
	for addr, want := range map[string]bool{
		"8.8.8.8": true, "2606:4700::1111": true, "127.0.0.1": false, "::1": false, "10.1.2.3": false, "172.16.0.1": false,
		"192.168.1.1": false, "169.254.169.254": false, "100.64.0.1": false, "0.0.0.0": false, "fd00::1": false, "fe80::1": false,
		"::ffff:127.0.0.1": false, "224.0.0.1": false,
	} {
		if got := PublicIP(net.ParseIP(addr)); got != want {
			t.Errorf("PublicIP(%s) = %v, want %v", addr, got, want)
		}
	}
}

// Review SRV-12: on a multi-tenant server, requests to addresses entered in
// the browser cannot reach the provider's own network, by IP or by a name
// that resolves to one.
func TestOutboundClientReachesOnlyPublicAddresses(t *testing.T) {
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("INTERNAL-ONLY-DATA"))
	}))
	defer internal.Close()
	db, key := servertest.DB(t)
	s, err := New(Config{DBPath: db, AuditKeyFile: key, AdminToken: admin, PublicOutbound: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c := s.OutboundClient(0)
	if c == nil {
		t.Fatal("no restricted client")
	}
	port := internal.URL[strings.LastIndex(internal.URL, ":"):]
	for _, u := range []string{internal.URL, "http://localhost" + port} {
		resp, err := c.Get(u)
		if err == nil {
			resp.Body.Close()
			t.Fatalf("reached %s", u)
		}
		if !strings.Contains(err.Error(), "not a public internet address") {
			t.Fatalf("%s: %v", u, err)
		}
	}
	// A single-organization server keeps its callers' own clients.
	db2, key2 := servertest.DB(t)
	s2, err := New(Config{DBPath: db2, AuditKeyFile: key2, AdminToken: admin})
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if s2.OutboundClient(0) != nil || s2.PublicOutboundOnly() {
		t.Fatal("a single-organization server restricts outbound requests")
	}
}
