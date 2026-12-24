// SPDX-License-Identifier: FSL-1.1-ALv2

// Package trackertest provides fake Jira Cloud and ServiceNow servers that
// follow the real APIs' rules where they matter, for tests and demos of
// ticket sync without a real tracker.
package trackertest

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
)

// ---------------------------------------------------------------- fake Jira

// Jira implements the Jira Cloud REST v3 calls the client makes, with
// Jira's rules where they matter: basic auth, labels without spaces, and
// statuses reached only through the workflow's transitions.
type Jira struct {
	Email, Token string // accepted credentials
	Project      string
	mu           sync.Mutex
	Issues       []*Issue
	Writes       int
}

// Issue is a fake Jira issue.
type Issue struct {
	Key, Summary, Priority, Assignee string
	Labels                           []string
	Description                      any // the ADF document, as sent
	Done                             bool
	Comments                         []string
}

// Snapshot returns a copy of the issues, safe to read while the fake
// serves requests (the local lab's board page shows it).
func (f *Jira) Snapshot() []Issue {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]Issue, len(f.Issues))
	for i, is := range f.Issues {
		out[i] = *is
		out[i].Labels = append([]string(nil), is.Labels...)
		out[i].Comments = append([]string(nil), is.Comments...)
	}
	return out
}

func (f *Jira) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if u, p, ok := r.BasicAuth(); !ok || u != f.Email || p != f.Token {
		w.WriteHeader(401)
		return
	}
	var body map[string]any
	if r.Body != nil {
		json.NewDecoder(r.Body).Decode(&body)
	}
	if r.Method != "GET" && r.URL.Path != "/rest/api/3/search/jql" {
		f.Writes++
	}
	issue := func(key string) *Issue {
		for _, i := range f.Issues {
			if i.Key == key {
				return i
			}
		}
		return nil
	}
	jsonOut := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(v)
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/rest/api/3/"), "/")
	switch {
	case r.Method == "GET" && r.URL.Path == "/rest/api/3/myself":
		jsonOut(200, map[string]string{"displayName": "Rewrap Bot", "emailAddress": f.Email})
	case r.Method == "GET" && r.URL.Path == "/rest/api/3/project/"+f.Project:
		jsonOut(200, map[string]string{"key": f.Project, "name": "Security"})
	case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/rest/api/3/project/"):
		jsonOut(404, map[string]any{"errorMessages": []string{"No project could be found with key '" + strings.TrimPrefix(r.URL.Path, "/rest/api/3/project/") + "'."}})
	case r.Method == "POST" && r.URL.Path == "/rest/api/3/search/jql":
		jql := body["jql"].(string)
		want := map[string]bool{}
		if m := regexp.MustCompile(`labels = "([^"]+)"`).FindStringSubmatch(jql); m != nil {
			want[m[1]] = true
		}
		if m := regexp.MustCompile(`labels in \(([^)]*)\)`).FindStringSubmatch(jql); m != nil {
			for _, q := range regexp.MustCompile(`"([^"]+)"`).FindAllStringSubmatch(m[1], -1) {
				want[q[1]] = true
			}
		}
		out := []any{}
		for n := len(f.Issues) - 1; n >= 0; n-- { // ORDER BY created DESC
			i := f.Issues[n]
			for _, l := range i.Labels {
				if want[l] {
					cat := "new"
					if i.Done {
						cat = "done"
					}
					out = append(out, map[string]any{"id": i.Key, "key": i.Key, "fields": map[string]any{"labels": i.Labels, "description": i.Description, "status": map[string]any{"statusCategory": map[string]any{"key": cat}}}})
					break
				}
			}
		}
		jsonOut(200, map[string]any{"issues": out})
	case r.Method == "POST" && r.URL.Path == "/rest/api/3/issue":
		fl := body["fields"].(map[string]any)
		i := &Issue{Key: fmt.Sprintf(f.Project+"-%d", len(f.Issues)+1), Summary: fl["summary"].(string)}
		for _, l := range fl["labels"].([]any) {
			if strings.ContainsAny(l.(string), " ") {
				jsonOut(400, map[string]any{"errors": map[string]string{"labels": "cannot contain spaces"}})
				return
			}
			i.Labels = append(i.Labels, l.(string))
		}
		if p, ok := fl["priority"].(map[string]any); ok {
			i.Priority = p["name"].(string)
		}
		if a, ok := fl["assignee"].(map[string]any); ok {
			i.Assignee = a["id"].(string)
		}
		if fl["project"].(map[string]any)["key"] != f.Project || fl["description"].(map[string]any)["type"] != "doc" {
			jsonOut(400, map[string]any{"errorMessages": []string{"bad project or description"}})
			return
		}
		i.Description = fl["description"]
		f.Issues = append(f.Issues, i)
		jsonOut(201, map[string]any{"id": i.Key, "key": i.Key})
	case len(parts) >= 2 && parts[0] == "issue":
		i := issue(parts[1])
		if i == nil {
			jsonOut(404, map[string]any{"errorMessages": []string{"Issue does not exist"}})
			return
		}
		switch {
		case len(parts) == 2 && r.Method == "PUT":
			fl := body["fields"].(map[string]any)
			i.Summary = fl["summary"].(string)
			i.Description = fl["description"]
			i.Labels = nil
			for _, l := range fl["labels"].([]any) {
				i.Labels = append(i.Labels, l.(string))
			}
			w.WriteHeader(204)
		case len(parts) == 3 && parts[2] == "comment":
			b, _ := json.Marshal(body["body"])
			i.Comments = append(i.Comments, string(b))
			jsonOut(201, map[string]any{"id": "1"})
		case len(parts) == 3 && parts[2] == "transitions" && r.Method == "GET":
			jsonOut(200, map[string]any{"transitions": []any{
				map[string]any{"id": "21", "name": "In Progress", "to": map[string]any{"statusCategory": map[string]any{"key": "indeterminate"}}},
				map[string]any{"id": "31", "name": "Done", "to": map[string]any{"statusCategory": map[string]any{"key": "done"}}},
			}})
		case len(parts) == 3 && parts[2] == "transitions" && r.Method == "POST":
			if body["transition"].(map[string]any)["id"] != "31" {
				jsonOut(400, map[string]any{"errorMessages": []string{"wrong transition"}})
				return
			}
			i.Done = true
			w.WriteHeader(204)
		default:
			w.WriteHeader(405)
		}
	default:
		w.WriteHeader(404)
	}
}

// --------------------------------------------------------- fake ServiceNow

// ServiceNow implements the Table API calls the client makes, with ServiceNow's
// rules where they matter: references resolved from display values only
// with sysparm_input_display_value, and resolving an incident requires a
// close code and close notes.
type ServiceNow struct {
	Token   string // accepted bearer token
	mu      sync.Mutex
	Records []map[string]string
	Writes  int
	Groups  map[string]string // display name → sys_id
}

func (f *ServiceNow) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+f.Token {
		w.WriteHeader(401)
		return
	}
	jsonOut := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(v)
	}
	fail := func(msg string) { jsonOut(400, map[string]any{"error": map[string]string{"message": msg}}) }
	var body map[string]string
	if r.Method != "GET" {
		f.Writes++
		b, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(b, &body); err != nil {
			fail("bad json")
			return
		}
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/now/table/incident")
	out := func(rec map[string]string) map[string]string {
		return map[string]string{"sys_id": rec["sys_id"], "number": rec["number"], "active": rec["active"], "state": rec["state"], "correlation_id": rec["correlation_id"], "correlation_display": rec["correlation_display"]}
	}
	apply := func(rec map[string]string) bool {
		for k, v := range body {
			if k == "assignment_group" {
				if r.URL.Query().Get("sysparm_input_display_value") != "true" {
					fail("assignment_group: not a sys_id")
					return false
				}
				if f.Groups[v] == "" {
					fail("Invalid group: " + v)
					return false
				}
				v = f.Groups[v]
			}
			rec[k] = v
		}
		if rec["state"] == "6" {
			if rec["close_code"] == "" || rec["close_notes"] == "" {
				fail("Data Policy Exception: Resolution code and Resolution notes are mandatory")
				return false
			}
			rec["active"] = "false"
		}
		return true
	}
	switch {
	case r.Method == "GET" && path == "":
		conds := encodedQuery(r.URL.Query().Get("sysparm_query"))
		res := []any{}
		for n := len(f.Records) - 1; n >= 0; n-- {
			if conds.match(f.Records[n]) {
				res = append(res, out(f.Records[n]))
			}
		}
		jsonOut(200, map[string]any{"result": res})
	case r.Method == "POST" && path == "":
		rec := map[string]string{"sys_id": fmt.Sprintf("%032d", len(f.Records)+1), "number": fmt.Sprintf("INC%07d", len(f.Records)+1), "active": "true", "state": "1"}
		if !apply(rec) {
			return
		}
		f.Records = append(f.Records, rec)
		jsonOut(201, map[string]any{"result": out(rec)})
	case r.Method == "PATCH" && strings.HasPrefix(path, "/"):
		for _, rec := range f.Records {
			if rec["sys_id"] == path[1:] {
				if !apply(rec) {
					return
				}
				jsonOut(200, map[string]any{"result": out(rec)})
				return
			}
		}
		fail("No Record found")
	default:
		w.WriteHeader(404)
	}
}

// Lock and Unlock guard the exported fields while a test reads them.
func (f *Jira) Lock()   { f.mu.Lock() }
func (f *Jira) Unlock() { f.mu.Unlock() }

// Lock and Unlock guard the exported fields while a test reads them.
func (f *ServiceNow) Lock()   { f.mu.Lock() }
func (f *ServiceNow) Unlock() { f.mu.Unlock() }

// snCond is one field=value condition of an encoded query.
type snCond struct{ field, value string }

// snQuery is an encoded query read as ServiceNow reads it: conditions
// joined by ^ (and) or ^OR (or); ^^ is a literal caret; ORDERBY terms are
// ignored. It holds groups of and-ed conditions, any of which matches.
type snQuery [][]snCond

func encodedQuery(q string) snQuery {
	var terms []string
	var cur strings.Builder
	for i := 0; i < len(q); i++ {
		if q[i] == '^' {
			if i+1 < len(q) && q[i+1] == '^' {
				cur.WriteByte('^')
				i++
				continue
			}
			terms = append(terms, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(q[i])
	}
	terms = append(terms, cur.String())
	var out snQuery
	for _, t := range terms {
		or := false
		if strings.HasPrefix(t, "ORDERBY") || t == "" {
			continue
		}
		if rest, ok := strings.CutPrefix(t, "OR"); ok {
			t, or = rest, true
		}
		k, v, ok := strings.Cut(t, "=")
		if !ok {
			continue
		}
		if or || len(out) == 0 {
			out = append(out, nil)
		}
		out[len(out)-1] = append(out[len(out)-1], snCond{k, v})
	}
	return out
}

func (q snQuery) match(rec map[string]string) bool {
	for _, group := range q {
		ok := true
		for _, c := range group {
			if rec[c.field] != c.value {
				ok = false
			}
		}
		if ok {
			return true
		}
	}
	return false
}
