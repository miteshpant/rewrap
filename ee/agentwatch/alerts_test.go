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
		if err := checkURL(bad); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	for _, good := range []string{"https://hooks.slack.com/services/T0/B0/xyz", "https://siem.example.com/hook", "http://127.0.0.1:9000/hook", "http://localhost:9000/hook", ""} {
		if err := checkURL(good); err != nil {
			t.Errorf("refused %s: %v", good, err)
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
