// SPDX-License-Identifier: FSL-1.1-ALv2

package agentwatch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"

	aw "github.com/miteshpant/rewrap/pkg/agentwatch"
	"github.com/miteshpant/rewrap/server"
	"github.com/miteshpant/rewrap/server/api"
)

const (
	alertsKey       = "agentwatch_alerts"        // channel settings
	alertsRecentKey = "agentwatch_alerts_recent" // the latest alerts, for the page
	maxEventsBody   = 1 << 20
	maxEventsPerReq = 500
	maxAlertsHour   = 300 // per agent; beyond it, one "suppressed" alert
	dedupWindow     = time.Hour
	recentKept      = 100
	fieldMax        = 300
)

// AlertSettings are where alerts go. The URLs are credentials (a Slack
// webhook URL holds its token): they are never returned or audited.
type AlertSettings struct {
	WebhookURL  string `json:"webhook_url,omitempty"`
	SlackURL    string `json:"slack_webhook_url,omitempty"`
	MinSeverity string `json:"min_severity,omitempty"` // default high
}

// Alert is one alert, as sent and as listed on the page.
type Alert struct {
	Time     time.Time `json:"time"`
	Severity string    `json:"severity"`
	Rule     string    `json:"rule"`
	Message  string    `json:"message"`
	Host     string    `json:"host"`
	User     string    `json:"user,omitempty"`
	Agent    string    `json:"agent,omitempty"`
	Path     string    `json:"path,omitempty"`
	Source   string    `json:"source"` // event (from an agent's log, at once) or report
}

type alerter struct {
	// allowPrivate lets alerts go to this machine and to private networks
	// (an internal SIEM): REWRAP_ALERTS_ALLOW_PRIVATE=1. Link-local (cloud
	// metadata), multicast and reserved addresses stay refused.
	allowPrivate bool
	mu           sync.Mutex
	seen         map[string]time.Time // dedup key: last alert
	hourly       map[string][]time.Time
	client       *http.Client
	now          func() time.Time
	// resolve looks a host up; tests replace it.
	resolve func(ctx context.Context, host string) ([]net.IP, error)
	// publicOnly sends alerts only to public internet addresses (a
	// multi-tenant server: server.PublicOutboundOnly).
	publicOnly bool
	// queue holds alerts to deliver: they are sent in the background, in
	// order, so that a slow channel never holds up the agent or the
	// request that raised them.
	queue chan queued
	start sync.Once
}

type queued struct {
	s AlertSettings
	a Alert
}

// alertQueue is how many alerts can wait for delivery; beyond it, alerts
// are recorded (audit, page) but not sent.
const alertQueue = 1000

func newAlerter(now func() time.Time) *alerter {
	a := &alerter{seen: map[string]time.Time{}, hourly: map[string][]time.Time{}, now: now, queue: make(chan queued, alertQueue),
		resolve: func(ctx context.Context, host string) ([]net.IP, error) {
			return net.DefaultResolver.LookupIP(ctx, "ip", host)
		}}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	a.client = &http.Client{
		Timeout: 8 * time.Second,
		// Never follow a redirect: it could point anywhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			// No proxy: the address checked above must be the one dialled.
			Proxy: nil,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				ips, err := a.resolve(ctx, host)
				if err != nil {
					return nil, err
				}
				for _, ip := range ips {
					if blockedIP(ip, a.allowPrivate) || (a.publicOnly && !server.PublicIP(ip)) {
						return nil, fmt.Errorf("alerts: %s resolves to %s, which alerts are never sent to", host, ip)
					}
				}
				if len(ips) == 0 {
					return nil, fmt.Errorf("alerts: %s does not resolve", host)
				}
				// Dial the address checked, not a fresh lookup.
				return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].String(), port))
			},
		},
	}
	return a
}

// Addresses alerts are never sent to: link-local (cloud metadata at
// 169.254.169.254), unspecified, multicast, broadcast, documentation and
// reserved ranges.
var alwaysBlocked = cidrs("0.0.0.0/8", "169.254.0.0/16", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24",
	"203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "::/128", "fe80::/10", "ff00::/8", "2001:db8::/32", "100::/64")

// Addresses inside an organization: this machine, private networks
// (RFC 1918), carrier-grade NAT, unique local IPv6, and NAT64 prefixes
// (which carry an IPv4 address of any kind). Refused unless private
// alert destinations are allowed.
var privateNets = cidrs("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
	"::1/128", "fc00::/7", "64:ff9b::/96", "64:ff9b:1::/48")

func cidrs(list ...string) []*net.IPNet {
	var out []*net.IPNet
	for _, c := range list {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic(err)
		}
		out = append(out, n)
	}
	return out
}

func inNets(ip net.IP, nets []*net.IPNet) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// blockedIP reports an address alerts are never sent to; private ones
// too unless allowPrivate. An IPv4 address carried in IPv6 (::ffff:a.b.c.d,
// ::a.b.c.d, 6to4 2002::/16, NAT64) is checked as the IPv4 address.
func blockedIP(ip net.IP, allowPrivate bool) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	} else if len(ip) == net.IPv6len {
		switch {
		case ip[0] == 0x20 && ip[1] == 0x02: // 6to4
			if blockedIP(net.IP(ip[2:6]), allowPrivate) {
				return true
			}
		case isZero(ip[:12]): // IPv4-compatible ::a.b.c.d
			return blockedIP(net.IP(ip[12:16]), allowPrivate)
		case inNets(ip, cidrs("64:ff9b::/96")):
			if blockedIP(net.IP(ip[12:16]), allowPrivate) {
				return true
			}
		}
	}
	if inNets(ip, alwaysBlocked) || ip.Equal(net.IPv4bcast) {
		return true
	}
	return !allowPrivate && inNets(ip, privateNets)
}

func isZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

var metadataHosts = map[string]bool{"metadata.google.internal": true, "metadata": true, "instance-data": true}

// oddIP is a host that some resolvers read as an IPv4 address written in
// another form: decimal (2130706433), hex (0x7f000001), octal (0177.0.0.1)
// or with parts left out (127.1).
var oddIP = regexp.MustCompile(`(?i)^(0x[0-9a-f]*|[0-9]+)(\.(0x[0-9a-f]*|[0-9]+)){0,3}\.?$`)

// checkURL refuses alert URLs that could reach the server's own cloud
// metadata, this machine or the private network (unless allowPrivate), or
// that speak plain HTTP beyond this machine.
func checkURL(raw string, allowPrivate bool) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%q is not a URL", redactURL(raw))
	}
	if u.User != nil {
		return errors.New("a URL with a user name or password in it is refused")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if metadataHosts[host] {
		return fmt.Errorf("%s is a cloud metadata address", host)
	}
	if strings.Contains(host, "%") {
		return fmt.Errorf("%s: an address with a zone is refused", host)
	}
	ip := net.ParseIP(host)
	if ip == nil && oddIP.MatchString(host) {
		return fmt.Errorf("%s is an IP address written in an unusual form; write it as a.b.c.d", host)
	}
	if ip != nil && blockedIP(ip, allowPrivate) {
		if !blockedIP(ip, true) {
			return fmt.Errorf("%s is on this machine or a private network; set REWRAP_ALERTS_ALLOW_PRIVATE=1 on the server to send alerts there", host)
		}
		return fmt.Errorf("%s is a link-local or reserved address", host)
	}
	loopback := host == "localhost" || strings.HasSuffix(host, ".localhost") || (ip != nil && ip.IsLoopback())
	if loopback && !allowPrivate {
		return fmt.Errorf("%s is this machine; set REWRAP_ALERTS_ALLOW_PRIVATE=1 on the server to send alerts there", host)
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && loopback:
	default:
		return errors.New("alert URLs must use https (plain http only to this machine, for testing)")
	}
	return nil
}

func redactURL(s string) string {
	if u, err := url.Parse(s); err == nil && u.Host != "" {
		return u.Scheme + "://" + u.Host + "/…"
	}
	return "(not a URL)"
}

// clean makes a field safe to show anywhere: no control characters, no
// newlines, at most fieldMax characters.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' || r == '\u202e' || r == '\u202d' {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > fieldMax {
		s = string(r[:fieldMax]) + "…"
	}
	return s
}

// slackEscape neutralises Slack's markup: <!channel>, <@U123>, <url|text>.
func slackEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// ---------------------------------------------------------------- settings

// storedAlerts is the stored form of the settings: the URLs sealed with
// the server's secret key (server.SealSecret), as a tracker's token is, so
// a copy of the database alone does not reveal them. Versions before this
// stored them in WebhookURL and SlackURL; those are read and sealed on the
// next start.
type storedAlerts struct {
	AlertSettings
	Sealed string `json:"sealed,omitempty"`
}

const alertsSecretUse = "agentwatch alert urls"

func (x *Extension) alertSettings() AlertSettings {
	var st storedAlerts
	if v, _ := x.s.Setting(alertsKey); v != "" {
		json.Unmarshal([]byte(v), &st)
	}
	s := st.AlertSettings
	if st.Sealed != "" {
		var urls AlertSettings
		if b, err := x.s.OpenSecret(alertsSecretUse, st.Sealed); err == nil && json.Unmarshal(b, &urls) == nil {
			s.WebhookURL, s.SlackURL = urls.WebhookURL, urls.SlackURL
		}
	}
	if s.MinSeverity == "" {
		s.MinSeverity = "high"
	}
	return s
}

// saveAlertSettings stores the settings with the URLs sealed.
func (x *Extension) saveAlertSettings(s AlertSettings) error {
	st := storedAlerts{AlertSettings: AlertSettings{MinSeverity: s.MinSeverity}}
	if s.WebhookURL != "" || s.SlackURL != "" {
		b, _ := json.Marshal(AlertSettings{WebhookURL: s.WebhookURL, SlackURL: s.SlackURL})
		sealed, err := x.s.SealSecret(alertsSecretUse, b)
		if err != nil {
			return err
		}
		st.Sealed = sealed
	}
	b, _ := json.Marshal(st)
	return x.s.SetSetting(alertsKey, string(b))
}

// sealStoredURLs seals URLs an earlier version stored in the clear.
func (x *Extension) sealStoredURLs() error {
	var st storedAlerts
	v, _ := x.s.Setting(alertsKey)
	if v == "" || json.Unmarshal([]byte(v), &st) != nil || (st.WebhookURL == "" && st.SlackURL == "") {
		return nil
	}
	return x.saveAlertSettings(x.alertSettings())
}

// getAlerts returns where alerts go, without the URLs (credentials).
func (x *Extension) getAlerts(w http.ResponseWriter, _ *http.Request, _ *api.Principal) {
	s := x.alertSettings()
	server.WriteJSON(w, 200, map[string]any{"webhook": s.WebhookURL != "", "slack": s.SlackURL != "", "min_severity": s.MinSeverity})
}

// putAlerts changes the channels: a URL left out keeps the saved one (the
// page cannot show it), "" clears it.
func (x *Extension) putAlerts(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	var body struct {
		WebhookURL  *string `json:"webhook_url"`
		SlackURL    *string `json:"slack_webhook_url"`
		MinSeverity string  `json:"min_severity"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		server.WriteError(w, 400, "alerts: "+err.Error())
		return
	}
	in := x.alertSettings()
	if body.WebhookURL != nil {
		in.WebhookURL = strings.TrimSpace(*body.WebhookURL)
	}
	if body.SlackURL != nil {
		in.SlackURL = strings.TrimSpace(*body.SlackURL)
	}
	if body.MinSeverity != "" {
		in.MinSeverity = body.MinSeverity
	}
	if !contains(aw.Severities, in.MinSeverity) {
		server.WriteError(w, 400, "alerts: min_severity must be low, medium, high or critical")
		return
	}
	for _, u := range []string{in.WebhookURL, in.SlackURL} {
		if err := checkURL(u, x.alerts.allowPrivate); err != nil {
			server.WriteError(w, 400, "alerts: "+err.Error())
			return
		}
		if pu, err := url.Parse(u); err == nil && u != "" && x.alerts.publicOnly {
			h := strings.ToLower(pu.Hostname())
			if ip := net.ParseIP(h); h == "localhost" || (ip != nil && !server.PublicIP(ip)) {
				server.WriteError(w, 400, "alerts: this server sends alerts only to public internet addresses")
				return
			}
		}
	}
	if err := x.saveAlertSettings(in); err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	x.s.Audit(api.Actor(p), "agentwatch.alerts.update", "", fmt.Sprintf("webhook %v, slack %v, from %s", in.WebhookURL != "", in.SlackURL != "", in.MinSeverity))
	server.WriteJSON(w, 200, map[string]any{"webhook": in.WebhookURL != "", "slack": in.SlackURL != "", "min_severity": in.MinSeverity})
}

// testAlerts sends a test alert to the configured channels.
func (x *Extension) testAlerts(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	s := x.alertSettings()
	if s.WebhookURL == "" && s.SlackURL == "" {
		server.WriteError(w, 409, "no alert channel configured")
		return
	}
	errs := x.deliver(r.Context(), s, Alert{Time: x.Now().UTC(), Severity: "low", Rule: "test", Message: "Rewrap test alert: AI agent alerts reach this channel.", Host: "rewrap-server", Source: "test"})
	if len(errs) > 0 {
		server.WriteJSON(w, 200, map[string]any{"ok": false, "error": strings.Join(errs, "; ")})
		return
	}
	server.WriteJSON(w, 200, map[string]any{"ok": true})
}

// ---------------------------------------------------------------- events

// agentEvents receives what an agent's logs show at once (alert_interval).
// The host is the agent's, never what the body claims.
func (x *Extension) agentEvents(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	b, err := io.ReadAll(io.LimitReader(r.Body, maxEventsBody+1))
	if err != nil {
		server.WriteError(w, 400, err.Error())
		return
	}
	if len(b) > maxEventsBody {
		server.WriteError(w, 413, "events larger than 1 MB")
		return
	}
	var evs []aw.Event
	if err := json.Unmarshal(b, &evs); err != nil {
		server.WriteError(w, 400, "not a list of agentwatch events")
		return
	}
	if len(evs) > maxEventsPerReq {
		evs = evs[:maxEventsPerReq]
	}
	host := x.agentHost(p.ID, "")
	pol, _, _ := x.context()
	var alerts []Alert
	for _, e := range evs {
		e.Host = host
		if e.Path == "" {
			continue
		}
		v := pol.CheckEvent(e)
		if v == nil {
			continue
		}
		alerts = append(alerts, Alert{Time: e.Time, Severity: v.Severity, Rule: v.Rule, Message: v.Message, Host: host, User: e.User, Agent: e.Agent, Path: e.Path, Source: "event"})
	}
	sent := x.raise(r.Context(), "agent:"+p.ID, api.Actor(p), alerts)
	server.WriteJSON(w, 200, map[string]any{"events": len(evs), "alerts": sent})
}

// raise de-duplicates alerts, caps them per source, audits each, keeps the
// latest for the page and sends those at or above the minimum severity.
func (x *Extension) raise(ctx context.Context, source, actor string, alerts []Alert) int {
	if len(alerts) == 0 {
		return 0
	}
	al := x.alerts
	now := al.now()
	var keep []Alert
	suppressed := 0
	al.mu.Lock()
	recent := al.hourly[source][:0]
	for _, t := range al.hourly[source] {
		if now.Sub(t) < time.Hour {
			recent = append(recent, t)
		}
	}
	for _, a := range alerts {
		a.Message, a.Host, a.User, a.Agent, a.Path = clean(a.Message), clean(a.Host), clean(a.User), clean(a.Agent), clean(a.Path)
		if a.Time.IsZero() || a.Time.After(now.Add(5*time.Minute)) {
			a.Time = now // an agent's clock does not decide when an alert happened
		}
		k := strings.Join([]string{a.Host, a.User, a.Agent, a.Path, a.Rule, a.Message}, "|")
		if t, ok := al.seen[k]; ok && now.Sub(t) < dedupWindow {
			continue
		}
		if len(recent) >= maxAlertsHour {
			suppressed++
			continue
		}
		al.seen[k] = now
		recent = append(recent, now)
		keep = append(keep, a)
	}
	al.hourly[source] = recent
	for k, t := range al.seen {
		if now.Sub(t) > dedupWindow {
			delete(al.seen, k)
		}
	}
	al.mu.Unlock()
	if suppressed > 0 {
		keep = append(keep, Alert{Time: now, Severity: "high", Rule: "alerts-suppressed", Source: "rewrap-server",
			Message: fmt.Sprintf("%d more alerts from %s in the last hour were not sent (more than %d an hour); see the AI agents page", suppressed, clean(source), maxAlertsHour)})
	}
	s := x.alertSettings()
	for _, a := range keep {
		x.s.Audit(actor, "agentwatch.alert", a.Host+"/"+a.User+"/"+a.Agent, a.Severity+" "+a.Rule+": "+a.Message)
		if aw.SeverityAtLeast(a.Severity, s.MinSeverity) && (s.WebhookURL != "" || s.SlackURL != "") {
			x.send(s, a)
		}
	}
	x.remember(keep)
	return len(keep)
}

// send queues an alert for delivery in the background.
func (x *Extension) send(s AlertSettings, a Alert) {
	al := x.alerts
	al.start.Do(func() {
		go func() {
			for q := range al.queue {
				x.deliver(context.Background(), q.s, q.a)
			}
		}()
	})
	select {
	case al.queue <- queued{s, a}:
	default:
		x.s.Audit("rewrap-server", "agentwatch.alert.failed", "", fmt.Sprintf("alert not sent: more than %d alerts are waiting for delivery (%s %s)", alertQueue, a.Severity, a.Rule))
	}
}

func (x *Extension) remember(alerts []Alert) {
	if len(alerts) == 0 {
		return
	}
	var list []Alert
	if v, _ := x.s.Setting(alertsRecentKey); v != "" {
		json.Unmarshal([]byte(v), &list)
	}
	list = append(alerts, list...)
	if len(list) > recentKept {
		list = list[:recentKept]
	}
	b, _ := json.Marshal(list)
	x.s.SetSetting(alertsRecentKey, string(b))
}

func (x *Extension) recentAlerts() []Alert {
	list := []Alert{}
	if v, _ := x.s.Setting(alertsRecentKey); v != "" {
		json.Unmarshal([]byte(v), &list)
	}
	return list
}

// deliver posts an alert to each channel; failures are audited, not
// returned to whoever caused the alert.
func (x *Extension) deliver(ctx context.Context, s AlertSettings, a Alert) []string {
	var errs []string
	post := func(name, u string, body any) {
		if u == "" {
			return
		}
		if err := checkURL(u, x.alerts.allowPrivate); err != nil {
			errs = append(errs, name+": "+err.Error())
			return
		}
		b, _ := json.Marshal(body)
		ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "POST", u, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "rewrap-server")
		resp, err := x.alerts.client.Do(req)
		if err != nil {
			// The error can name the URL, which holds a token: keep only the host.
			errs = append(errs, name+": not delivered to "+redactURL(u))
			return
		}
		io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		if resp.StatusCode/100 != 2 {
			errs = append(errs, fmt.Sprintf("%s: %s answered HTTP %d", name, redactURL(u), resp.StatusCode))
		}
	}
	post("webhook", s.WebhookURL, map[string]any{"source": "rewrap", "kind": "agentwatch.alert", "alert": a})
	text := fmt.Sprintf("*Rewrap AI agent alert* [%s] %s", strings.ToUpper(a.Severity), slackEscape(a.Message))
	post("slack", s.SlackURL, map[string]any{"text": text})
	for _, e := range errs {
		x.s.Audit("rewrap-server", "agentwatch.alert.failed", "", e)
	}
	return errs
}

func contains(s []string, x string) bool {
	for _, v := range s {
		if v == x {
			return true
		}
	}
	return false
}
