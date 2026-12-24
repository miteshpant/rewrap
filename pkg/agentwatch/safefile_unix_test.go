// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build !windows

package agentwatch

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Adversarial: FIFOs where agentwatch reads (a cloned repository's
// .mcp.json, an agent's config, a session log) must not hang the scan.
func TestFIFOsDoNotHang(t *testing.T) {
	h := t.TempDir()
	write(t, filepath.Join(h, ".claude", "settings.json"), `{}`)
	os.MkdirAll(filepath.Join(h, "src", "repo"), 0o700)
	os.MkdirAll(filepath.Join(h, ".cursor"), 0o700)
	os.MkdirAll(filepath.Join(h, ".claude", "projects", "p"), 0o700)
	for _, p := range []string{
		filepath.Join(h, "src", "repo", ".mcp.json"),
		filepath.Join(h, ".cursor", "mcp.json"),
		filepath.Join(h, ".claude.json"),
		filepath.Join(h, ".claude", "projects", "p", "s.jsonl"),
	} {
		if err := syscall.Mkfifo(p, 0o600); err != nil {
			t.Skip("no FIFOs here:", err)
		}
	}
	done := make(chan *Report, 1)
	go func() {
		r, _ := Scan(Options{GOOS: "linux", Homes: []Home{{User: "ana", Path: h}}, NoProcesses: true, Logs: true})
		done <- r
	}()
	select {
	case r := <-done:
		if r == nil || len(byFamily(r, "ana")) == 0 {
			t.Fatalf("scan with FIFOs: %+v", r)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a FIFO hung the scan")
	}
}
