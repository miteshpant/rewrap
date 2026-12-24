// SPDX-License-Identifier: FSL-1.1-ALv2

package tickets

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Jira is Jira Cloud (REST API v3). Tickets are found by a label derived
// from the Rewrap key; the findings digest is kept in a second label so an
// unchanged ticket is recognised without local state.
type Jira struct {
	BaseURL   string            // https://your-site.atlassian.net
	Email     string            // account the API token belongs to
	Token     string            // API token
	Project   string            // project key, e.g. SEC
	IssueType string            // default "Task"
	Labels    []string          // added to every ticket, e.g. ["quantum-readiness"]
	Assignees map[string]string // owner name or email → Jira accountId (optional)
	HTTP      *http.Client
}

func (j *Jira) Name() string { return "jira" }

// jiraLabel turns a key into a label (labels cannot contain spaces).
func jiraLabel(prefix, v string) string {
	var b strings.Builder
	b.WriteString(prefix)
	for _, r := range strings.ToLower(v) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	s := b.String()
	if len(s) > 255 {
		s = s[:255]
	}
	return s
}

// keyLabel is the label a key is found by. Labels hold only lower-case
// letters, digits and -_. , so a key with anything else (upper case, a
// space, a letter of another script, or _ itself) would share its label
// with another key: /srv/Pay and /srv/pay, or two folders in Cyrillic of
// the same length. Such keys get a short hash of the exact key appended.
func (j *Jira) keyLabel(key string) string {
	v := strings.TrimPrefix(key, "rewrap:")
	l := jiraLabel("rewrap-", v)
	if losslessLabel(v) && len(l) < 255 {
		return l
	}
	h := sha256.Sum256([]byte(key))
	suffix := "-" + hex.EncodeToString(h[:])[:12]
	if len(l) > 255-len(suffix) {
		l = l[:255-len(suffix)]
	}
	return l + suffix
}

// legacyLabel is the label earlier versions gave a key.
func (j *Jira) legacyLabel(key string) string {
	return jiraLabel("rewrap-", strings.TrimPrefix(key, "rewrap:"))
}

// losslessLabel reports whether jiraLabel keeps every character of v,
// apart from ":" (the only character written as _).
func losslessLabel(v string) bool {
	for _, r := range v {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.' || r == ':') {
			return false
		}
	}
	return true
}

// jqlString quotes a value for JQL.
func jqlString(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// adfText is the text of an Atlassian Document.
func adfText(v any) string {
	var b strings.Builder
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if t, ok := x["text"].(string); ok {
				b.WriteString(t)
				b.WriteByte('\n')
			}
			walk(x["content"])
		case []any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	walk(v)
	return b.String()
}

func (j *Jira) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(j.BaseURL, "/")+path, body)
	if err != nil {
		return err
	}
	req.SetBasicAuth(j.Email, j.Token)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	hc := j.HTTP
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
			ErrorMessages []string          `json:"errorMessages"`
			Errors        map[string]string `json:"errors"`
		}
		json.Unmarshal(b, &e)
		msg := strings.Join(e.ErrorMessages, "; ")
		for k, v := range e.Errors {
			msg += fmt.Sprintf(" %s: %s", k, v)
		}
		if strings.TrimSpace(msg) == "" {
			msg = http.StatusText(resp.StatusCode)
		}
		return fmt.Errorf("jira %s %s: %d %s", method, path, resp.StatusCode, strings.TrimSpace(msg))
	}
	if out != nil && len(b) > 0 {
		return json.Unmarshal(b, out)
	}
	return nil
}

type jiraIssue struct {
	ID     string `json:"id"`
	Key    string `json:"key"`
	Fields struct {
		Labels      []string `json:"labels"`
		Description any      `json:"description"`
		Status      struct {
			StatusCategory struct {
				Key string `json:"key"` // new, indeterminate, done
			} `json:"statusCategory"`
		} `json:"status"`
		Created string `json:"created"`
	} `json:"fields"`
}

func (j *Jira) ticket(is jiraIssue) *Ticket {
	t := &Ticket{ID: is.Key, Ref: is.Key, URL: strings.TrimRight(j.BaseURL, "/") + "/browse/" + is.Key, Open: is.Fields.Status.StatusCategory.Key != "done"}
	for _, l := range is.Fields.Labels {
		if d, ok := strings.CutPrefix(l, "rewrap-digest-"); ok {
			t.Digest = d
		}
	}
	return t
}

// Find returns the open ticket with the key's label, else the newest one.
// A ticket an earlier version labelled with a label several keys share is
// taken only if its description names this exact key.
func (j *Jira) Find(ctx context.Context, key string) (*Ticket, error) {
	label, legacy := j.keyLabel(key), j.legacyLabel(key)
	labels := "labels = " + jqlString(label)
	fields := []string{"status", "labels", "created"}
	if legacy != label {
		labels = "labels in (" + jqlString(label) + ", " + jqlString(legacy) + ")"
		fields = append(fields, "description")
	}
	jql := fmt.Sprintf(`project = %s AND %s ORDER BY created DESC`, jqlString(j.Project), labels)
	var res struct {
		Issues []jiraIssue `json:"issues"`
	}
	err := j.do(ctx, "POST", "/rest/api/3/search/jql", map[string]any{"jql": jql, "fields": fields, "maxResults": 20}, &res)
	if err != nil {
		return nil, err
	}
	var newest *Ticket
	for _, is := range res.Issues {
		if !slices.Contains(is.Fields.Labels, label) && !strings.Contains(adfText(is.Fields.Description), "("+key+")") {
			continue // another key's ticket under the shared old label
		}
		t := j.ticket(is)
		if t.Open {
			return t, nil
		}
		if newest == nil {
			newest = t
		}
	}
	return newest, nil
}

// adf renders plain text as an Atlassian Document: a paragraph per block,
// bullet lists for lines starting with "- ".
func adf(text string) map[string]any {
	var content []any
	para := func(s string) {
		content = append(content, map[string]any{"type": "paragraph", "content": []any{map[string]any{"type": "text", "text": s}}})
	}
	for _, block := range strings.Split(strings.TrimSpace(text), "\n\n") {
		lines := strings.Split(block, "\n")
		var items []any
		var plain []string
		for _, l := range lines {
			if strings.HasPrefix(l, "- ") {
				items = append(items, map[string]any{"type": "listItem", "content": []any{map[string]any{"type": "paragraph", "content": []any{map[string]any{"type": "text", "text": l[2:]}}}}})
			} else if l != "" {
				plain = append(plain, l)
			}
		}
		for _, p := range plain {
			para(p)
		}
		if len(items) > 0 {
			content = append(content, map[string]any{"type": "bulletList", "content": items})
		}
	}
	return map[string]any{"type": "doc", "version": 1, "content": content}
}

func (j *Jira) labels(c Content) []string {
	ls := append([]string{"rewrap", j.keyLabel(c.Key), "rewrap-digest-" + c.Digest}, j.Labels...)
	return ls
}

func (j *Jira) fields(c Content) map[string]any {
	f := map[string]any{
		"summary":     truncate(c.Summary, 250),
		"description": adf(c.Body),
		"labels":      j.labels(c),
		"priority":    map[string]any{"name": []string{"", "Highest", "High", "Medium", "Low"}[c.Priority]},
	}
	if id := j.Assignees[c.Owner]; id != "" {
		f["assignee"] = map[string]any{"id": id}
	}
	return f
}

func (j *Jira) Create(ctx context.Context, c Content) (*Ticket, error) {
	it := j.IssueType
	if it == "" {
		it = "Task"
	}
	f := j.fields(c)
	f["project"] = map[string]any{"key": j.Project}
	f["issuetype"] = map[string]any{"name": it}
	var res struct {
		ID  string `json:"id"`
		Key string `json:"key"`
	}
	err := j.do(ctx, "POST", "/rest/api/3/issue", map[string]any{"fields": f}, &res)
	if err != nil && strings.Contains(err.Error(), "priority") {
		// Some projects hide the priority field; create without it.
		delete(f, "priority")
		err = j.do(ctx, "POST", "/rest/api/3/issue", map[string]any{"fields": f}, &res)
	}
	if err != nil {
		return nil, err
	}
	return &Ticket{ID: res.Key, Ref: res.Key, URL: strings.TrimRight(j.BaseURL, "/") + "/browse/" + res.Key, Open: true, Digest: c.Digest}, nil
}

func (j *Jira) Update(ctx context.Context, t *Ticket, c Content, note string) error {
	f := j.fields(c)
	delete(f, "priority") // leave triage decisions to people
	if err := j.do(ctx, "PUT", "/rest/api/3/issue/"+url.PathEscape(t.ID), map[string]any{"fields": f}, nil); err != nil {
		return err
	}
	return j.do(ctx, "POST", "/rest/api/3/issue/"+url.PathEscape(t.ID)+"/comment", map[string]any{"body": adf(note)}, nil)
}

func (j *Jira) Close(ctx context.Context, t *Ticket, note string) error {
	if err := j.do(ctx, "POST", "/rest/api/3/issue/"+url.PathEscape(t.ID)+"/comment", map[string]any{"body": adf(note)}, nil); err != nil {
		return err
	}
	var tr struct {
		Transitions []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
			To   struct {
				StatusCategory struct {
					Key string `json:"key"`
				} `json:"statusCategory"`
			} `json:"to"`
		} `json:"transitions"`
	}
	if err := j.do(ctx, "GET", "/rest/api/3/issue/"+url.PathEscape(t.ID)+"/transitions", nil, &tr); err != nil {
		return err
	}
	for _, x := range tr.Transitions {
		if x.To.StatusCategory.Key == "done" {
			return j.do(ctx, "POST", "/rest/api/3/issue/"+url.PathEscape(t.ID)+"/transitions", map[string]any{"transition": map[string]any{"id": x.ID}}, nil)
		}
	}
	return errors.New("jira: no transition to a done status is available for " + t.Ref)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.TrimSpace(s[:n-1]) + "…"
}

// Check signs in and reads the project, for a settings page's "Test
// connection". It changes nothing.
func (j *Jira) Check(ctx context.Context) (string, error) {
	var me struct {
		DisplayName  string `json:"displayName"`
		EmailAddress string `json:"emailAddress"`
	}
	if err := j.do(ctx, "GET", "/rest/api/3/myself", nil, &me); err != nil {
		return "", err
	}
	var pr struct {
		Key  string `json:"key"`
		Name string `json:"name"`
	}
	if err := j.do(ctx, "GET", "/rest/api/3/project/"+url.PathEscape(j.Project), nil, &pr); err != nil {
		return "", fmt.Errorf("signed in as %s, but project %s: %w", firstNonEmpty(me.DisplayName, me.EmailAddress, j.Email), j.Project, err)
	}
	return fmt.Sprintf("Signed in as %s; project %s (%s) found.", firstNonEmpty(me.DisplayName, me.EmailAddress, j.Email), pr.Key, pr.Name), nil
}

func firstNonEmpty(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}
