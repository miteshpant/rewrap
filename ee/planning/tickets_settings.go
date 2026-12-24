// SPDX-License-Identifier: FSL-1.1-ALv2

package planning

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/tickets"
	"github.com/miteshpant/rewrap/server"
	"github.com/miteshpant/rewrap/server/api"
)

// Jira or ServiceNow can be connected in the browser instead of the server's
// configuration file. The settings are stored in the database; the token or
// password is stored encrypted (server.SealSecret) and is never sent back:
// the API only says whether one is set. A tracker in the configuration file
// takes precedence and cannot be changed from the browser.

const (
	ticketSettingsKey = "tickets_settings"
	ticketSecretUse   = "tickets credentials"
)

// TrackerSettings is what an administrator enters in the browser.
type TrackerSettings struct {
	Tracker string `json:"tracker"` // jira or servicenow
	URL     string `json:"url"`
	// Jira
	Project   string `json:"project,omitempty"`
	IssueType string `json:"issue_type,omitempty"`
	Email     string `json:"email,omitempty"`
	// ServiceNow
	Table        string `json:"table,omitempty"`
	DefaultGroup string `json:"default_group,omitempty"`
	User         string `json:"user,omitempty"`
	// Both
	Unassigned bool   `json:"unassigned,omitempty"`
	AutoSync   string `json:"auto_sync,omitempty"`
	ReportURL  string `json:"report_url,omitempty"`
	// Secrets: accepted on input only. Empty on an update keeps the stored one.
	Token    string `json:"token,omitempty"`
	Password string `json:"password,omitempty"`
}

type storedTrackerSettings struct {
	TrackerSettings
	Sealed string `json:"sealed"` // the sealed secrets
}

type trackerSecrets struct {
	Token    string `json:"token,omitempty"`
	Password string `json:"password,omitempty"`
}

func (t TrackerSettings) config() *TicketsConfig {
	c := &TicketsConfig{Unassigned: t.Unassigned, AutoSync: t.AutoSync, ReportURL: t.ReportURL}
	switch t.Tracker {
	case "jira":
		c.Jira = &JiraConfig{URL: t.URL, Project: t.Project, IssueType: t.IssueType}
	case "servicenow":
		c.ServiceNow = &ServiceNowConfig{URL: t.URL, Table: t.Table, DefaultGroup: t.DefaultGroup}
	}
	return c
}

func (t TrackerSettings) creds(sec trackerSecrets) creds {
	if t.Tracker == "jira" {
		return creds{JiraEmail: t.Email, JiraToken: sec.Token}
	}
	if t.User != "" {
		return creds{SNUser: t.User, SNPassword: sec.Password}
	}
	return creds{SNToken: sec.Token}
}

// browserCreds are the credentials of settings entered in the browser,
// with the client that reaches only public addresses when the server
// requires it (review SRV-12).
func (x *Extension) browserCreds(t TrackerSettings, sec trackerSecrets) creds {
	c := t.creds(sec)
	c.client = x.s.OutboundClient(30 * time.Second)
	return c
}

// validate checks settings before they are saved or tested.
func (t *TrackerSettings) validate() error {
	t.Tracker = strings.ToLower(strings.TrimSpace(t.Tracker))
	t.URL = strings.TrimRight(strings.TrimSpace(t.URL), "/")
	t.Project = strings.ToUpper(strings.TrimSpace(t.Project))
	t.Email, t.User = strings.TrimSpace(t.Email), strings.TrimSpace(t.User)
	t.Table, t.DefaultGroup, t.IssueType = strings.TrimSpace(t.Table), strings.TrimSpace(t.DefaultGroup), strings.TrimSpace(t.IssueType)
	switch t.Tracker {
	case "jira":
		if t.Project == "" || t.Email == "" {
			return errors.New("Jira needs the project key and the account's email")
		}
	case "servicenow":
	default:
		return errors.New("tracker must be jira or servicenow")
	}
	u, err := url.Parse(t.URL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.RawQuery != "" {
		return errors.New("url must be the site's address, such as https://acme.atlassian.net")
	}
	// Credentials travel to this address: plain HTTP only on this machine or
	// a private network (a tracker run for testing), never over the internet.
	if u.Scheme == "http" && !privateHost(u.Hostname()) {
		return errors.New("url must use https")
	}
	if t.AutoSync != "" {
		if _, err := parseAutoSync(t.AutoSync); err != nil {
			return err
		}
	}
	if t.ReportURL != "" {
		if r, err := url.Parse(t.ReportURL); err != nil || (r.Scheme != "https" && r.Scheme != "http") {
			return errors.New("report_url must be an http(s) address")
		}
	}
	return nil
}

// publicHostName reports whether h, as written, may be a public address:
// not localhost nor a non-public IP (names are checked again when dialled).
func publicHostName(h string) bool {
	if strings.EqualFold(h, "localhost") || strings.HasSuffix(strings.ToLower(h), ".localhost") {
		return false
	}
	ip := net.ParseIP(h)
	return ip == nil || server.PublicIP(ip)
}

func privateHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && (ip.IsLoopback() || ip.IsPrivate())
}

func (x *Extension) storedTracker() (*storedTrackerSettings, error) {
	v, err := x.s.Setting(ticketSettingsKey)
	if err != nil || v == "" {
		return nil, err
	}
	var st storedTrackerSettings
	if err := json.Unmarshal([]byte(v), &st); err != nil {
		return nil, fmt.Errorf("stored tracker settings: %w", err)
	}
	return &st, nil
}

func (x *Extension) openSecrets(st *storedTrackerSettings) (trackerSecrets, error) {
	var sec trackerSecrets
	if st.Sealed == "" {
		return sec, nil
	}
	b, err := x.s.OpenSecret(ticketSecretUse, st.Sealed)
	if err != nil {
		return sec, fmt.Errorf("tracker credentials: %w", err)
	}
	return sec, json.Unmarshal(b, &sec)
}

func fileHasTracker(c *TicketsConfig) bool {
	return c != nil && (c.Jira != nil || c.ServiceNow != nil)
}

// effectiveTickets is the tracker configuration in force: the configuration
// file's ("file"), else the one set in the browser ("browser"), else none.
func (x *Extension) effectiveTickets() (*TicketsConfig, creds, string, error) {
	if fileHasTracker(x.Tickets) {
		return x.Tickets, envCreds(), "file", nil
	}
	st, err := x.storedTracker()
	if err != nil {
		return nil, creds{}, "browser", err
	}
	if st == nil {
		return x.Tickets, creds{}, "none", nil
	}
	sec, err := x.openSecrets(st)
	if err != nil {
		return nil, creds{}, "browser", err
	}
	c := st.config()
	if x.Tickets != nil && x.Tickets.MaxNew > 0 {
		c.MaxNew = x.Tickets.MaxNew
	}
	return c, x.browserCreds(st.TrackerSettings, sec), "browser", nil
}

// ticketsSettings returns the settings without their secrets (administrators).
func (x *Extension) ticketsSettings(w http.ResponseWriter, _ *http.Request, _ *api.Principal) {
	if fileHasTracker(x.Tickets) {
		out := map[string]any{"source": "file"}
		if x.Tickets.Jira != nil {
			out["tracker"], out["url"], out["project"] = "jira", x.Tickets.Jira.URL, x.Tickets.Jira.Project
		} else {
			out["tracker"], out["url"] = "servicenow", x.Tickets.ServiceNow.URL
		}
		server.WriteJSON(w, 200, out)
		return
	}
	st, err := x.storedTracker()
	if err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	if st == nil {
		server.WriteJSON(w, 200, map[string]any{"source": "none"})
		return
	}
	sec, err := x.openSecrets(st)
	out := map[string]any{"source": "browser", "settings": st.TrackerSettings,
		"has_token": sec.Token != "", "has_password": sec.Password != ""}
	if err != nil {
		out["error"] = err.Error()
	}
	server.WriteJSON(w, 200, out)
}

// readSettings parses a request's settings, filling secrets left empty
// from the stored ones when the tracker and address are unchanged.
func (x *Extension) readSettings(r *http.Request) (TrackerSettings, trackerSecrets, error) {
	var in TrackerSettings
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<16))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return in, trackerSecrets{}, fmt.Errorf("bad request: %w", err)
	}
	if err := in.validate(); err != nil {
		return in, trackerSecrets{}, err
	}
	if x.s.PublicOutboundOnly() {
		if u, err := url.Parse(in.URL); err == nil && !publicHostName(u.Hostname()) {
			return in, trackerSecrets{}, errors.New("url must be a public internet address: this server does not reach private networks for settings entered in the browser")
		}
	}
	sec := trackerSecrets{Token: in.Token, Password: in.Password}
	in.Token, in.Password = "", ""
	if old, _ := x.storedTracker(); old != nil && old.Tracker == in.Tracker && old.URL == in.URL {
		// Keep a stored secret only for the same site: a changed address must
		// not receive credentials meant for another.
		if prev, err := x.openSecrets(old); err == nil {
			if sec.Token == "" && sec.Password == "" {
				sec = prev
			}
		}
	}
	if in.Tracker == "servicenow" && in.User == "" {
		sec.Password = ""
	}
	if in.Tracker == "servicenow" && in.User != "" {
		sec.Token = ""
	}
	if in.Tracker == "jira" {
		sec.Password = ""
	}
	return in, sec, nil
}

func (x *Extension) putTicketsSettings(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	if fileHasTracker(x.Tickets) {
		server.WriteError(w, 409, "the tracker is set in the server's configuration file; change it there")
		return
	}
	in, sec, err := x.readSettings(r)
	if err != nil {
		server.WriteError(w, 400, err.Error())
		return
	}
	if _, err := in.config().tracker(in.creds(sec)); err != nil {
		server.WriteError(w, 400, err.Error())
		return
	}
	b, _ := json.Marshal(sec)
	sealed, err := x.s.SealSecret(ticketSecretUse, b)
	if err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	st, _ := json.Marshal(storedTrackerSettings{TrackerSettings: in, Sealed: sealed})
	if err := x.s.SetSetting(ticketSettingsKey, string(st)); err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	target := in.URL
	if in.Project != "" {
		target += " " + in.Project
	}
	x.s.Audit(api.Actor(p), "tickets.settings.update", in.Tracker, target)
	server.WriteJSON(w, 200, map[string]any{"source": "browser", "settings": in, "has_token": sec.Token != "", "has_password": sec.Password != ""})
}

func (x *Extension) deleteTicketsSettings(w http.ResponseWriter, _ *http.Request, p *api.Principal) {
	if fileHasTracker(x.Tickets) {
		server.WriteError(w, 409, "the tracker is set in the server's configuration file; change it there")
		return
	}
	if err := x.s.SetSetting(ticketSettingsKey, ""); err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	x.s.Audit(api.Actor(p), "tickets.settings.delete", "", "")
	w.WriteHeader(204)
}

// testTickets checks the settings in the request, or the ones in force when
// the request has none, without changing anything in the tracker.
func (x *Extension) testTickets(w http.ResponseWriter, r *http.Request, _ *api.Principal) {
	var tr tickets.Tracker
	var err error
	if r.ContentLength != 0 {
		in, sec, e := x.readSettings(r)
		if e != nil {
			server.WriteError(w, 400, e.Error())
			return
		}
		tr, err = in.config().tracker(x.browserCreds(in, sec))
	} else {
		tc, cr, _, e := x.effectiveTickets()
		if e != nil {
			server.WriteError(w, 400, e.Error())
			return
		}
		tr, err = tc.tracker(cr)
	}
	if err != nil {
		server.WriteError(w, 400, err.Error())
		return
	}
	ck, ok := tr.(interface {
		Check(context.Context) (string, error)
	})
	if !ok {
		server.WriteError(w, 400, "this tracker cannot be tested")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	msg, err := ck.Check(ctx)
	if err != nil {
		server.WriteJSON(w, 200, map[string]any{"ok": false, "detail": err.Error()})
		return
	}
	server.WriteJSON(w, 200, map[string]any{"ok": true, "detail": msg})
}
