// SPDX-License-Identifier: FSL-1.1-ALv2

package agentwatch

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Adversarial: every way an alert URL could reach the server's own cloud
// metadata, or travel the internet in clear, is refused when it is saved.
func TestCheckURLRefusesSSRF(t *testing.T) {
	for _, bad := range []string{
		"http://169.254.169.254/latest/meta-data/", // AWS metadata
		"https://169.254.169.254/",                 // same, over https
		"https://metadata.google.internal/computeMetadata/v1/",
		"https://[fe80::1]/hook",                // IPv6 link-local
		"https://0.0.0.0/hook",                  // unspecified
		"http://hooks.example.com/x",            // clear text to the internet
		"https://user:pass@hooks.example.com/x", // credentials in the URL
		"ftp://hooks.example.com/x",             // not http(s)
		"file:///etc/passwd",                    // not a network URL
		"javascript:alert(1)",                   // not a URL at all
		"https://224.0.0.1/hook",                // multicast
	} {
		if err := checkURL(bad, false); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	for _, good := range []string{"https://hooks.slack.com/services/T0/B0/xyz", "https://siem.example.com/hook", ""} {
		if err := checkURL(good, false); err != nil {
			t.Errorf("refused %s: %v", good, err)
		}
	}
	// This machine only when the server allows private destinations
	// (REWRAP_ALERTS_ALLOW_PRIVATE=1), for testing.
	for _, local := range []string{"http://127.0.0.1:9000/hook", "http://localhost:9000/hook"} {
		if err := checkURL(local, false); err == nil {
			t.Errorf("accepted %s by default", local)
		}
		if err := checkURL(local, true); err != nil {
			t.Errorf("refused %s when allowed: %v", local, err)
		}
	}
}

// Adversarial: a name that looks public but resolves to the metadata
// address (DNS rebinding) is refused when the connection is made.
func TestDialRefusesRebinding(t *testing.T) {
	a := newAlerter(time.Now)
	a.resolve = func(context.Context, string) ([]net.IP, error) { return []net.IP{net.ParseIP("169.254.169.254")}, nil }
	_, err := a.client.Post("https://innocent.example.com/hook", "application/json", strings.NewReader("{}"))
	if err == nil || !strings.Contains(err.Error(), "never sent to") {
		t.Fatalf("rebinding to metadata not refused: %v", err)
	}
}

// Adversarial: a webhook that redirects (to an internal service) is not
// followed.
func TestNoRedirects(t *testing.T) {
	var hits atomic.Int32
	inner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer inner.Close()
	outer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, inner.URL, http.StatusTemporaryRedirect)
	}))
	defer outer.Close()
	a := newAlerter(time.Now)
	a.allowPrivate = true // the test servers are on this machine
	resp, err := a.client.Post(outer.URL, "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTemporaryRedirect || hits.Load() != 0 {
		t.Fatalf("redirect followed: status %d, inner hits %d", resp.StatusCode, hits.Load())
	}
}

// Adversarial: what an agent sends cannot inject markup, newlines or
// direction tricks into an alert, nor make one huge.
func TestCleanAndSlackEscape(t *testing.T) {
	if got := slackEscape("<!channel> see <https://evil.example|your bank> & <@U123>"); strings.ContainsAny(got, "<>") || !strings.Contains(got, "&lt;!channel&gt;") || !strings.Contains(got, "&amp;") {
		t.Errorf("slack escape: %q", got)
	}
	got := clean("/home/ana/.ssh/id_rsa\n[CRITICAL] fake line\r\x1b[31mred\u202etxt.exe")
	if strings.ContainsAny(got, "\n\r\x1b\u202e") {
		t.Errorf("control characters kept: %q", got)
	}
	if r := []rune(clean(strings.Repeat("A", 5000))); len(r) > fieldMax+1 {
		t.Errorf("field not capped: %d", len(r))
	}
	if redactURL("https://hooks.slack.com/services/T0/B0/SECRETTOKEN") != "https://hooks.slack.com/…" {
		t.Error("redactURL keeps the path")
	}
}

// Adversarial: every address form that reaches this machine, a private
// network or cloud metadata is refused, when saved and when dialled.
func TestPrivateAlertDestinations(t *testing.T) {
	for _, bad := range []string{
		"https://10.0.0.5/hook", "https://172.16.3.4/hook", "https://192.168.1.10/hook", // private
		"https://100.64.0.1/hook",                   // carrier-grade NAT
		"https://[fd00::1]/hook",                    // unique local IPv6
		"https://[::1]/hook", "https://127.0.0.1/x", // this machine
		"https://localhost/x", "https://app.localhost/x",
		"https://[64:ff9b::a9fe:a9fe]/hook", // NAT64 of 169.254.169.254
		"https://[::ffff:10.0.0.1]/hook",    // IPv4-mapped
		"https://[2002:a9fe:a9fe::1]/hook",  // 6to4 of 169.254.169.254
		"https://0x7f000001/hook",           // hex
		"https://2130706433/hook",           // decimal
		"https://0177.0.0.1/hook",           // octal
		"https://127.1/hook",                // parts left out
		"https://169.254.169.254./latest",   // a trailing dot
		"https://[fe80::1%25eth0]/hook",     // a zone
		"https://255.255.255.255/hook",      // broadcast
	} {
		if err := checkURL(bad, false); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	// Even when private destinations are allowed, metadata stays refused.
	for _, bad := range []string{"https://169.254.169.254/", "https://[64:ff9b::a9fe:a9fe]/", "https://[::ffff:169.254.169.254]/"} {
		if err := checkURL(bad, true); err == nil {
			t.Errorf("accepted %s with private allowed", bad)
		}
	}
	if err := checkURL("https://10.0.0.5/hook", true); err != nil {
		t.Errorf("an internal SIEM refused when allowed: %v", err)
	}
	// A public name that resolves to a private address is refused when
	// the connection is made (the test endpoint cannot scan the network).
	for _, ip := range []string{"10.1.2.3", "127.0.0.1", "fd00::5", "100.64.1.1", "64:ff9b::a00:1"} {
		a := newAlerter(time.Now)
		a.resolve = func(context.Context, string) ([]net.IP, error) { return []net.IP{net.ParseIP(ip)}, nil }
		if _, err := a.client.Post("https://innocent.example.com/hook", "application/json", strings.NewReader("{}")); err == nil || !strings.Contains(err.Error(), "never sent to") {
			t.Errorf("%s dialled: %v", ip, err)
		}
	}
}
