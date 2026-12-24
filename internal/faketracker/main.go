// SPDX-License-Identifier: FSL-1.1-ALv2

// Command faketracker serves the fake ServiceNow (or Jira) from
// pkg/tickets/trackertest on a local port, for browser tests and demos of
// ticket sync without a real tracker.
//
//	go run ./internal/faketracker -addr 127.0.0.1:18300 -kind servicenow -token t -groups "Storage,Security Operations"
//
// With -kind jira, http://<addr>/board shows the issues as a page that
// refreshes itself, for demos and recordings (no sign-in; it only reads).
package main

import (
	"encoding/json"
	"flag"
	"html/template"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"

	"github.com/miteshpant/rewrap/pkg/tickets/trackertest"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:18300", "listen address")
	kind := flag.String("kind", "servicenow", "servicenow or jira")
	token := flag.String("token", "t", "accepted token (Jira: API token for email bot@example.com)")
	groups := flag.String("groups", "", "comma-separated ServiceNow assignment groups that exist")
	project := flag.String("project", "SEC", "Jira project key")
	flag.Parse()
	// Every kind also takes webhooks (POST /hooks/NAME) and lists what came
	// in (GET /hooks/NAME), so the lab can show Rewrap's alerts arriving.
	hooks := &hookStore{got: map[string][]json.RawMessage{}}
	var h http.Handler
	switch *kind {
	case "servicenow":
		g := map[string]string{}
		for _, n := range strings.Split(*groups, ",") {
			if n = strings.TrimSpace(n); n != "" {
				g[n] = "grp-" + n
			}
		}
		h = &trackertest.ServiceNow{Token: *token, Groups: g}
	case "jira":
		j := &trackertest.Jira{Email: "bot@example.com", Token: *token, Project: *project}
		mux := http.NewServeMux()
		mux.Handle("/", j)
		mux.HandleFunc("GET /board", func(w http.ResponseWriter, r *http.Request) { board(w, *project, j.Snapshot()) })
		h = mux
	default:
		log.Fatalf("unknown kind %q", *kind)
	}
	top := http.NewServeMux()
	top.Handle("/", h)
	top.HandleFunc("POST /hooks/{name}", hooks.post)
	top.HandleFunc("GET /hooks/{name}", hooks.list)
	log.Fatal(http.ListenAndServe(*addr, top))
}

type hookStore struct {
	mu  sync.Mutex
	got map[string][]json.RawMessage
}

func (s *hookStore) post(w http.ResponseWriter, r *http.Request) {
	b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil || !json.Valid(b) {
		http.Error(w, "not JSON", 400)
		return
	}
	s.mu.Lock()
	s.got[r.PathValue("name")] = append(s.got[r.PathValue("name")], b)
	s.mu.Unlock()
	w.WriteHeader(204)
}

func (s *hookStore) list(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	list := s.got[r.PathValue("name")]
	if list == nil {
		list = []json.RawMessage{}
	}
	json.NewEncoder(w).Encode(list)
}

var boardPage = template.Must(template.New("board").Parse(`<!doctype html>
<html><head><meta charset="utf-8"><meta http-equiv="refresh" content="3">
<title>{{.Project}} board (test Jira)</title>
<style>
body{font:15px -apple-system,system-ui,sans-serif;margin:2rem;color:#172b4d}
h1{font-size:1.3rem} .note{color:#5e6c84;font-size:.85rem}
table{border-collapse:collapse;width:100%;margin-top:1rem}
th,td{text-align:left;padding:.55rem .7rem;border-bottom:1px solid #dfe1e6;vertical-align:top}
th{background:#f4f5f7;font-size:.8rem;text-transform:uppercase;color:#5e6c84}
.k{font-weight:600;color:#0052cc;white-space:nowrap} .s{white-space:nowrap;padding:.1rem .45rem;border-radius:3px;font-size:.75rem;font-weight:700}
.todo{background:#dfe1e6} .done{background:#e3fcef;color:#006644} .c{color:#5e6c84;font-size:.85rem}
</style></head><body>
<h1>Project {{.Project}}: issues from Rewrap</h1>
<div class="note">A test Jira for local demos, not Atlassian's. This page refreshes every 3 seconds.</div>
<table><tr><th>Key</th><th>Summary</th><th>Priority</th><th>Status</th><th>Labels</th><th>Comments</th></tr>
{{range .Issues}}<tr><td class="k">{{.Key}}</td><td>{{.Summary}}</td><td>{{.Priority}}</td>
<td>{{if .Done}}<span class="s done">DONE</span>{{else}}<span class="s todo">TO DO</span>{{end}}</td>
<td class="c">{{range .Labels}}{{.}} {{end}}</td><td class="c">{{len .Comments}}</td></tr>
{{else}}<tr><td colspan="6" class="c">No issues yet. Connect Jira on Rewrap's Plan page and sync.</td></tr>{{end}}
</table></body></html>`))

func board(w http.ResponseWriter, project string, issues []trackertest.Issue) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := boardPage.Execute(w, map[string]any{"Project": project, "Issues": issues}); err != nil {
		log.Print(err)
	}
}
