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
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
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
	URL string `json:"url"`
	// Format is jsonl (default) or cef for a generic collector,
	// splunk-hec for Splunk's HTTP Event Collector, or azure-monitor for
	// Microsoft Sentinel through the Azure Monitor Logs Ingestion API.
	Format   string `json:"format,omitempty"`
	Interval string `json:"interval,omitempty"`  // default 30s
	TokenEnv string `json:"token_env,omitempty"` // the collector's token (a Splunk HEC token for splunk-hec), read from this env var
	// Azure (format azure-monitor): an app registration allowed to send to
	// the data collection rule; its secret comes from ClientSecretEnv.
	AzureTenantID   string `json:"azure_tenant_id,omitempty"`
	AzureClientID   string `json:"azure_client_id,omitempty"`
	ClientSecretEnv string `json:"client_secret_env,omitempty"`
	// AzureAuthority is the sign-in endpoint (default
	// https://login.microsoftonline.com; another for government clouds).
	AzureAuthority string `json:"azure_authority,omitempty"`
}

const cursorKey = "ee_audit_forward_seq"

// Forwarder posts new audit entries to a collector and remembers how far it got.
type Forwarder struct {
	Server *server.Server
	Config ForwardConfig
	Client *http.Client

	tokMu  sync.Mutex
	tok    string
	tokExp time.Time
}

// Name implements server.Extension.
func (*Forwarder) Name() string { return "audit-forward" }

// Register implements server.Extension: it starts forwarding in the background.
func (f *Forwarder) Register(s *server.Server) error {
	f.Server = s
	if f.Config.URL == "" {
		return fmt.Errorf("audit_forward: url is required")
	}
	switch f.Config.Format {
	case "", "jsonl", "cef", "splunk-hec":
	case "azure-monitor":
		if f.Config.AzureTenantID == "" || f.Config.AzureClientID == "" || f.Config.ClientSecretEnv == "" {
			return fmt.Errorf("audit_forward: azure-monitor needs azure_tenant_id, azure_client_id and client_secret_env")
		}
	default:
		return fmt.Errorf("audit_forward: format %q: use jsonl, cef, splunk-hec or azure-monitor", f.Config.Format)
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
	client := f.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	// Collectors limit request sizes (Azure takes at most 1 MB a call):
	// send in batches of bounded size, and shorten an entry too large for
	// any collector, so one entry cannot stall forwarding for good.
	per := len(entries)
	if f.Config.Format == "azure-monitor" {
		per = 500
	}
	for i := range entries {
		entries[i] = forwardable(entries[i])
	}
	for start := 0; start < len(entries); {
		end, size := start, 0
		for end < len(entries) && end-start < per {
			n := entrySize(entries[end])
			if end > start && size+n > maxBatchBytes {
				break
			}
			size += n
			end++
		}
		batch := entries[start:end]
		start = end
		req, err := f.request(ctx, client, batch)
		if err != nil {
			return start, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return start, err
		}
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		resp.Body.Close()
		if resp.StatusCode/100 != 2 {
			return start - len(batch), fmt.Errorf("collector returned HTTP %d", resp.StatusCode)
		}
		if err := f.Server.SetSetting(cursorKey, strconv.FormatInt(batch[len(batch)-1].Seq, 10)); err != nil {
			return start, err
		}
	}
	return len(entries), nil
}

// Forwarding limits, in bytes: a request body holds about maxBatchBytes at
// most, and an entry's details longer than maxForwardDetails are shortened
// in the forwarded copy (the server's own log keeps them whole).
const (
	maxBatchBytes     = 512 << 10
	maxForwardDetails = 32 << 10
	maxForwardField   = 4 << 10
)

// entrySize estimates an entry's size once encoded (escaping can grow text;
// the margin covers field names and the fixed fields).
func entrySize(e api.AuditEntry) int {
	return 256 + 2*(len(e.Actor)+len(e.Action)+len(e.Target)+len(e.Details))
}

// forwardable shortens the free-text fields of an oversized entry. Entries
// written by earlier versions could hold megabytes (an agent's error text),
// which collectors refuse, and the forwarder would retry them forever.
func forwardable(e api.AuditEntry) api.AuditEntry {
	if n := len(e.Details); n > maxForwardDetails {
		e.Details = server.Clip(e.Details, maxForwardDetails) + fmt.Sprintf(" [%d bytes in all: the full entry is in the server's audit log]", n)
	}
	e.Actor, e.Target = server.Clip(e.Actor, maxForwardField), server.Clip(e.Target, maxForwardField)
	return e
}

// request builds the collector request for a batch, in the format's
// protocol.
func (f *Forwarder) request(ctx context.Context, client *http.Client, entries []api.AuditEntry) (*http.Request, error) {
	var body bytes.Buffer
	contentType, auth := "text/plain", ""
	switch f.Config.Format {
	case "splunk-hec":
		// One event object per entry, concatenated, as HEC's /event
		// endpoint takes them.
		for _, e := range entries {
			b, err := json.Marshal(map[string]any{"time": float64(e.Time.UnixMilli()) / 1000, "host": "rewrap", "source": "rewrap",
				"sourcetype": "rewrap:audit", "event": e})
			if err != nil {
				return nil, err
			}
			body.Write(b)
			body.WriteByte('\n')
		}
		contentType = "application/json"
		if f.Config.TokenEnv != "" {
			auth = "Splunk " + os.Getenv(f.Config.TokenEnv)
		}
	case "azure-monitor":
		rows := make([]map[string]any, 0, len(entries))
		for _, e := range entries {
			rows = append(rows, AzureRow(e))
		}
		if err := json.NewEncoder(&body).Encode(rows); err != nil {
			return nil, err
		}
		tok, err := f.azureToken(ctx, client)
		if err != nil {
			return nil, err
		}
		contentType, auth = "application/json", "Bearer "+tok
	default:
		if err := Write(&body, f.Config.Format, entries); err != nil {
			return nil, err
		}
		if f.Config.TokenEnv != "" {
			auth = "Bearer " + os.Getenv(f.Config.TokenEnv)
		}
	}
	req, err := http.NewRequestWithContext(ctx, "POST", f.Config.URL, &body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	return req, nil
}

// azureToken gets (and reuses until shortly before it expires) a token for
// the Logs Ingestion API with the app registration's client credentials.
func (f *Forwarder) azureToken(ctx context.Context, client *http.Client) (string, error) {
	f.tokMu.Lock()
	defer f.tokMu.Unlock()
	if f.tok != "" && time.Now().Before(f.tokExp) {
		return f.tok, nil
	}
	authority := strings.TrimRight(f.Config.AzureAuthority, "/")
	if authority == "" {
		authority = "https://login.microsoftonline.com"
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {f.Config.AzureClientID},
		"client_secret": {os.Getenv(f.Config.ClientSecretEnv)}, "scope": {"https://monitor.azure.com//.default"}}
	req, err := http.NewRequestWithContext(ctx, "POST", authority+"/"+url.PathEscape(f.Config.AzureTenantID)+"/oauth2/v2.0/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var t struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&t) != nil || t.AccessToken == "" {
		return "", fmt.Errorf("azure sign-in for audit forwarding failed (HTTP %d): check azure_tenant_id, azure_client_id and the client secret", resp.StatusCode)
	}
	f.tok, f.tokExp = t.AccessToken, time.Now().Add(time.Duration(max(t.ExpiresIn-300, 60))*time.Second)
	return f.tok, nil
}

// AzureRow is an entry as a row of the RewrapAudit_CL table
// (integrations/sentinel/azuredeploy.json declares its columns).
func AzureRow(e api.AuditEntry) map[string]any {
	return map[string]any{"TimeGenerated": e.Time.UTC().Format(time.RFC3339Nano), "Seq": e.Seq, "Actor": e.Actor,
		"Action": e.Action, "Target": e.Target, "Details": e.Details, "Hash": e.Hash}
}
