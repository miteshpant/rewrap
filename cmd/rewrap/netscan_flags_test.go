//go:build !rewrap_scanner && !rewrap_remediator && !rewrap_finder && !rewrap_agentwatch

package main

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/pkg/netscan"
)

// A targets file may carry trailing comments; --sni sets the server name;
// --timeout bounds each connection; passwords never reach the report.
func TestScanTargetsCommentsSNIAndTimeout(t *testing.T) {
	t.Cleanup(func() { netscan.Timeout = netscan.DefaultTimeout })
	var sni atomic.Value
	sni.Store("")
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		if h.ServerName != "" {
			sni.Store(h.ServerName)
		}
		return nil, nil
	}}
	srv.StartTLS()
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "https://")

	// A port that accepts and never answers.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { time.Sleep(5 * time.Second); c.Close() }()
		}
	}()

	dir := t.TempDir()
	targets := filepath.Join(dir, "targets.txt")
	os.WriteFile(targets, []byte("# endpoints\n"+addr+"   # the web server\n\ntls+postgres://app:Pa55word@"+l.Addr().String()+"/db\n"), 0o644)
	out := filepath.Join(dir, "r.json")
	start := time.Now()
	r := cli(t, "", "scan", "--targets", targets, "--sni", "www.example.test", "--timeout", "300ms", "-o", out)
	if time.Since(start) > 3*time.Second {
		t.Fatalf("scan took %v with --timeout 300ms", time.Since(start))
	}
	b, _ := os.ReadFile(out)
	if strings.Contains(string(b)+r.stdout+r.stderr, "Pa55word") {
		t.Fatalf("password in output: %s %+v", b, r)
	}
	if !strings.Contains(string(b), `"sni": "www.example.test"`) || sni.Load() != "www.example.test" {
		t.Fatalf("sni not used (server saw %q): %s", sni.Load(), b)
	}
	if strings.Contains(string(b), "the web server") || !strings.Contains(string(b), `"findings": 1`) {
		t.Fatalf("comment not stripped: %s", b)
	}
	if r := cli(t, "", "scan", "--timeout", "0s", "tls://"+addr); r.code != 2 {
		t.Fatalf("zero timeout accepted: %+v", r)
	}
	if r := cli(t, "", "pqcheck", "--timeout", "2s", "--sni", "pq.example.test", "tls://"+addr); r.code != 0 || sni.Load() != "pq.example.test" {
		t.Fatalf("pqcheck --sni: %+v (server saw %q)", r, sni.Load())
	}
}

// A target that does not parse is not echoed with its password.
func TestPQCheckBadTargetHidesPassword(t *testing.T) {
	r := cli(t, "", "pqcheck", "tls://user:Bad%zzSecret@127.0.0.1:1")
	if r.code == 0 || strings.Contains(r.stdout+r.stderr, "zzSecret") {
		t.Fatalf("%+v", r)
	}
}
