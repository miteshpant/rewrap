// Package auditx exports the hash-chained audit log to SIEMs: on demand as
// JSON lines or CEF, and continuously by forwarding new entries to an HTTP
// collector (Splunk HEC, Elastic, Sentinel, Logforge and others accept one
// of these formats).
//
// SPDX-License-Identifier: FSL-1.1-ALv2
package auditx

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/miteshpant/rewrap"
	"github.com/miteshpant/rewrap/server"
	"github.com/miteshpant/rewrap/server/api"
)

// CEF renders one entry in ArcSight Common Event Format.
func CEF(e api.AuditEntry) string {
	hdr := strings.NewReplacer(`\`, `\\`, `|`, `\|`)
	ext := strings.NewReplacer(`\`, `\\`, `=`, `\=`, "\r", `\r`, "\n", `\n`)
	sev := 3
	switch {
	case strings.HasPrefix(e.Action, "auth.denied"), strings.HasPrefix(e.Action, "user."), strings.HasPrefix(e.Action, "policies."):
		sev = 6
	case strings.HasPrefix(e.Action, "agent.delete"):
		sev = 5
	}
	return fmt.Sprintf("CEF:0|Rewrap|Rewrap|%s|%s|%s|%d|rt=%d suser=%s act=%s cs1Label=target cs1=%s msg=%s cs2Label=hash cs2=%s cn1Label=seq cn1=%d",
		hdr.Replace(rewrap.Version), hdr.Replace(e.Action), hdr.Replace(e.Action), sev, e.Time.UnixMilli(),
		ext.Replace(e.Actor), ext.Replace(e.Action), ext.Replace(e.Target), ext.Replace(e.Details), e.Hash, e.Seq)
}

// Write renders entries as "jsonl" or "cef", one per line.
func Write(w io.Writer, format string, entries []api.AuditEntry) error {
	for _, e := range entries {
		var line string
		switch format {
		case "cef":
			line = CEF(e)
		case "jsonl", "":
			b, err := json.Marshal(e)
			if err != nil {
				return err
			}
			line = string(b)
		default:
			return fmt.Errorf("auditx: unknown format %q (jsonl, cef)", format)
		}
		if _, err := io.WriteString(w, line+"\n"); err != nil {
			return err
		}
	}
	return nil
}

// Export is a server extension adding GET /api/v1/ee/audit/export.
type Export struct{ s *server.Server }

// Name implements server.Extension.
func (*Export) Name() string { return "audit-export" }

// Register implements server.Extension.
func (x *Export) Register(s *server.Server) error {
	x.s = s
	s.Route("GET /api/v1/ee/audit/export", api.RoleAdmin, func(w http.ResponseWriter, r *http.Request, p *api.Principal) {
		format := r.URL.Query().Get("format")
		after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
		entries, err := s.AuditSince(after, 1_000_000)
		if err != nil {
			server.WriteError(w, 500, err.Error())
			return
		}
		ok, bad, _ := s.VerifyAudit()
		w.Header().Set("X-Rewrap-Audit-Chain", map[bool]string{true: "valid", false: fmt.Sprintf("broken at %d", bad)}[ok])
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="rewrap-audit.`+map[bool]string{true: "cef", false: "jsonl"}[format == "cef"]+`"`)
		if err := Write(w, format, entries); err != nil {
			server.WriteError(w, 400, err.Error())
			return
		}
		s.Audit(api.Actor(p), "audit.export", "", fmt.Sprintf("%d entries as %s", len(entries), format))
	})
	return nil
}

// ForwardConfig configures continuous forwarding.
type ForwardConfig struct {
	URL      string `json:"url"`
	Format   string `json:"format,omitempty"`    // jsonl (default) or cef
	Interval string `json:"interval,omitempty"`  // default 30s
	TokenEnv string `json:"token_env,omitempty"` // bearer token for the collector, read from this env var
}

const cursorKey = "ee_audit_forward_seq"

// Forwarder posts new audit entries to a collector and remembers how far it got.
type Forwarder struct {
	Server *server.Server
	Config ForwardConfig
	Client *http.Client
}

// Name implements server.Extension.
func (*Forwarder) Name() string { return "audit-forward" }

// Register implements server.Extension: it starts forwarding in the background.
func (f *Forwarder) Register(s *server.Server) error {
	f.Server = s
	if f.Config.URL == "" {
		return fmt.Errorf("audit_forward: url is required")
	}
	interval := 30 * time.Second
	if f.Config.Interval != "" {
		d, err := time.ParseDuration(f.Config.Interval)
		if err != nil {
			return fmt.Errorf("audit_forward: interval: %w", err)
		}
		interval = d
	}
	go func() {
		for {
			// One server forwards at a time, so the collector gets each
			// entry once however many servers share the database.
			if unlock, ok := s.TryClusterLock("audit-forward"); ok {
				if _, err := f.FlushOnce(context.Background()); err != nil {
					fmt.Fprintln(os.Stderr, "audit forward:", err)
				}
				unlock()
			}
			time.Sleep(interval)
		}
	}()
	return nil
}

// FlushOnce sends entries newer than the stored cursor. It returns how many
// were delivered; the cursor only advances after a 2xx response.
func (f *Forwarder) FlushOnce(ctx context.Context) (int, error) {
	cur, err := f.Server.Setting(cursorKey)
	if err != nil {
		return 0, err
	}
	after, _ := strconv.ParseInt(cur, 10, 64)
	entries, err := f.Server.AuditSince(after, 5000)
	if err != nil || len(entries) == 0 {
		return 0, err
	}
	var body bytes.Buffer
	if err := Write(&body, f.Config.Format, entries); err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", f.Config.URL, &body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "text/plain")
	if f.Config.TokenEnv != "" {
		req.Header.Set("Authorization", "Bearer "+os.Getenv(f.Config.TokenEnv))
	}
	client := f.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return 0, fmt.Errorf("collector returned HTTP %d", resp.StatusCode)
	}
	return len(entries), f.Server.SetSetting(cursorKey, strconv.FormatInt(entries[len(entries)-1].Seq, 10))
}
