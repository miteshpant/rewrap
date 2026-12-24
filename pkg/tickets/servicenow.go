// SPDX-License-Identifier: FSL-1.1-ALv2

package tickets

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ServiceNow files tickets in a table (incident by default) through the
// Table API. The Rewrap key goes in correlation_id, which ServiceNow
// provides for exactly this: linking records to an external system. The
// owner and team are sent as display values, so ServiceNow resolves them to
// its own users and groups.
type ServiceNow struct {
	BaseURL  string // https://your-instance.service-now.com
	User     string // basic auth, or
	Password string
	Token    string // an OAuth bearer token
	Table    string // default incident
	// Fields set on every new record, e.g. {"category": "security"}.
	Fields map[string]string
	// ResolveFields are set when closing; default for incidents:
	// state=6 (Resolved), close_code="Solved (Permanently)".
	ResolveFields map[string]string
	HTTP          *http.Client
}

func (s *ServiceNow) Name() string { return "servicenow" }

func (s *ServiceNow) table() string {
	if s.Table == "" {
		return "incident"
	}
	return s.Table
}

// tablePath is the table name as a path segment.
func (s *ServiceNow) tablePath() string { return url.PathEscape(s.table()) }

func (s *ServiceNow) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(s.BaseURL, "/")+path, body)
	if err != nil {
		return err
	}
	if s.Token != "" {
		req.Header.Set("Authorization", "Bearer "+s.Token)
	} else {
		req.SetBasicAuth(s.User, s.Password)
	}
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	hc := s.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 300 {
		var e struct {
			Error struct {
				Message string `json:"message"`
				Detail  string `json:"detail"`
			} `json:"error"`
		}
		json.Unmarshal(b, &e)
		msg := strings.TrimSpace(e.Error.Message + " " + e.Error.Detail)
		if msg == "" {
			msg = http.StatusText(resp.StatusCode)
		}
		return fmt.Errorf("servicenow %s %s: %d %s", method, strings.SplitN(path, "?", 2)[0], resp.StatusCode, msg)
	}
	if out != nil && len(b) > 0 {
		return json.Unmarshal(b, out)
	}
	return nil
}

type snRecord struct {
	SysID  string `json:"sys_id"`
	Number string `json:"number"`
	Active string `json:"active"`
	State  string `json:"state"`
	// CorrelationID is the Rewrap key; Find keeps only records whose key
	// is exactly the one asked for.
	CorrelationID string `json:"correlation_id"`
	// The digest of the findings last written, kept in the correlation
	// display field ("Rewrap <digest>").
	CorrelationDisplay string `json:"correlation_display"`
}

func (s *ServiceNow) ticket(r snRecord) *Ticket {
	t := &Ticket{ID: r.SysID, Ref: r.Number, Open: r.Active == "true",
		URL: fmt.Sprintf("%s/nav_to.do?uri=%s.do?sys_id=%s", strings.TrimRight(s.BaseURL, "/"), s.table(), r.SysID)}
	if d, ok := strings.CutPrefix(r.CorrelationDisplay, "Rewrap "); ok {
		t.Digest = d
	}
	return t
}

// snQueryValue makes a value safe inside an encoded query: a caret
// separates conditions (^OR, ^NQ, ^ORDERBY), so a literal one is written
// twice. Line breaks are refused outright: no Rewrap key holds one.
func snQueryValue(v string) (string, error) {
	if strings.ContainsAny(v, "\r\n\x00") {
		return "", fmt.Errorf("servicenow: key %q holds a line break", v)
	}
	return strings.ReplaceAll(v, "^", "^^"), nil
}

// Find returns the active record with the key, else the newest one. Only
// records whose correlation_id is exactly the key count, so a key holding
// query syntax (a folder named "x^ORactive=true") can never reach other
// records, even if the instance read the query differently.
func (s *ServiceNow) Find(ctx context.Context, key string) (*Ticket, error) {
	v, err := snQueryValue(key)
	if err != nil {
		return nil, err
	}
	q := url.Values{}
	q.Set("sysparm_query", "correlation_id="+v+"^ORDERBYDESCsys_created_on")
	q.Set("sysparm_fields", "sys_id,number,active,state,correlation_id,correlation_display")
	q.Set("sysparm_limit", "20")
	var res struct {
		Result []snRecord `json:"result"`
	}
	if err := s.do(ctx, "GET", "/api/now/table/"+s.tablePath()+"?"+q.Encode(), nil, &res); err != nil {
		return nil, err
	}
	var newest *Ticket
	for _, r := range res.Result {
		if r.CorrelationID != key {
			continue
		}
		t := s.ticket(r)
		if t.Open {
			return t, nil
		}
		if newest == nil {
			newest = t
		}
	}
	return newest, nil
}

func (s *ServiceNow) record(c Content) map[string]any {
	urg := []string{"", "1", "2", "2", "3"}[c.Priority]
	r := map[string]any{
		"short_description":   truncate(c.Summary, 160),
		"description":         c.Body,
		"correlation_id":      c.Key,
		"correlation_display": "Rewrap " + c.Digest,
		"urgency":             urg,
		"impact":              urg,
	}
	if c.Team != "" {
		r["assignment_group"] = c.Team
	}
	if c.Owner != "" {
		r["assigned_to"] = c.Owner
	}
	return r
}

const displayValues = "?sysparm_input_display_value=true&sysparm_fields=sys_id,number,active,state,correlation_id,correlation_display"

func (s *ServiceNow) Create(ctx context.Context, c Content) (*Ticket, error) {
	r := s.record(c)
	for k, v := range s.Fields {
		r[k] = v
	}
	var res struct {
		Result snRecord `json:"result"`
	}
	if err := s.do(ctx, "POST", "/api/now/table/"+s.tablePath()+displayValues, r, &res); err != nil {
		return nil, err
	}
	t := s.ticket(res.Result)
	t.Open = true
	return t, nil
}

func (s *ServiceNow) Update(ctx context.Context, t *Ticket, c Content, note string) error {
	r := s.record(c)
	delete(r, "urgency") // leave triage decisions to people
	delete(r, "impact")
	delete(r, "assigned_to")
	r["work_notes"] = note
	return s.do(ctx, "PATCH", "/api/now/table/"+s.tablePath()+"/"+url.PathEscape(t.ID)+displayValues, r, nil)
}

func (s *ServiceNow) Close(ctx context.Context, t *Ticket, note string) error {
	r := map[string]any{"work_notes": note, "close_notes": note}
	fields := s.ResolveFields
	if fields == nil {
		fields = map[string]string{"state": "6", "close_code": "Solved (Permanently)"}
	}
	for k, v := range fields {
		r[k] = v
	}
	return s.do(ctx, "PATCH", "/api/now/table/"+s.tablePath()+"/"+url.PathEscape(t.ID)+displayValues, r, nil)
}

// Check signs in and reads one record of the table, for a settings page's
// "Test connection". It changes nothing.
func (s *ServiceNow) Check(ctx context.Context) (string, error) {
	var out struct {
		Result []snRecord `json:"result"`
	}
	if err := s.do(ctx, "GET", "/api/now/table/"+s.tablePath()+"?sysparm_limit=1&sysparm_fields=sys_id", nil, &out); err != nil {
		return "", err
	}
	return fmt.Sprintf("Signed in; the %s table can be read.", s.table()), nil
}
