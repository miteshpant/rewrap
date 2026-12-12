// SPDX-License-Identifier: FSL-1.1-ALv2

// Command faketracker serves the fake ServiceNow (or Jira) from
// pkg/tickets/trackertest on a local port, for browser tests and demos of
// ticket sync without a real tracker.
//
//	go run ./internal/faketracker -addr 127.0.0.1:18300 -kind servicenow -token t -groups "Storage,Security Operations"
package main

import (
	"flag"
	"log"
	"net/http"
	"strings"

	"github.com/miteshpant/rewrap/pkg/tickets/trackertest"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:18300", "listen address")
	kind := flag.String("kind", "servicenow", "servicenow or jira")
	token := flag.String("token", "t", "accepted token (Jira: API token for email bot@example.com)")
	groups := flag.String("groups", "", "comma-separated ServiceNow assignment groups that exist")
	project := flag.String("project", "SEC", "Jira project key")
	flag.Parse()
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
		h = &trackertest.Jira{Email: "bot@example.com", Token: *token, Project: *project}
	default:
		log.Fatalf("unknown kind %q", *kind)
	}
	log.Fatal(http.ListenAndServe(*addr, h))
}
