// SPDX-License-Identifier: FSL-1.1-ALv2

package agentwatch

import (
	"path/filepath"
	"testing"
)

func TestOwners(t *testing.T) {
	dir := t.TempDir()
	people := filepath.Join(dir, "people.csv")
	write(t, people, "user,email,name\nana,ana@example.com,Ana Lima\nbuild-07/ci,platform@example.com,CI account\n")
	plan := filepath.Join(dir, "plan.json")
	write(t, plan, `{"systems":[
	  {"id":"payments","name":"Payments","owner":"payments-lead@example.com","team":"Payments SRE","patterns":["/srv/payments/","host:pay-*"]},
	  {"id":"build","name":"Build farm","owner":"platform@example.com","patterns":["host:build-07"]},
	  {"id":"data","name":"Data","owner":"data@example.com","patterns":["/data/*/warehouse"]}]}`)
	ps, err := LoadPeople(people)
	if err != nil || len(ps) != 2 {
		t.Fatalf("%v %v", ps, err)
	}
	ss, err := LoadPlan(plan)
	if err != nil || len(ss) != 3 {
		t.Fatalf("%v %v", ss, err)
	}
	cases := []struct {
		user, host, home string
		extra            []string
		person, system   string
		known            bool
	}{
		{"ana", "dev-laptop-12", "/Users/ana", nil, "ana@example.com", "", true},
		{"ana", "dev-laptop-12", "/Users/ana", []string{"/srv/payments/keys"}, "ana@example.com", "payments", true},
		{"bob", "PAY-API-3", "/home/bob", nil, "", "payments", true}, // host glob, case-insensitive
		{"ci", "build-07", "/home/ci", nil, "platform@example.com", "build", true},
		{"eve", "dev-laptop-9", "/data/eu/warehouse/eve", nil, "", "data", true},
		{"eve", "dev-laptop-9", "/home/eve", nil, "", "", false}, // nobody: unowned
	}
	for _, c := range cases {
		a := &Agent{User: c.user, Home: c.home, Capabilities: Capabilities{ExtraDirs: c.extra}}
		o := owner(a, c.host, ps, ss)
		if o.Person != c.person || o.System != c.system || o.Known != c.known {
			t.Errorf("%s@%s %s: %+v", c.user, c.host, c.home, o)
		}
	}
}

func TestLoadPeopleJSONAndErrors(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "people.json")
	write(t, p, `[{"user":"ana","email":"ana@example.com"}]`)
	if ps, err := LoadPeople(p); err != nil || ps[0].Email != "ana@example.com" {
		t.Fatalf("%v %v", ps, err)
	}
	write(t, p, "login,mail\nana,a@x\n")
	if _, err := LoadPeople(p); err == nil {
		t.Fatal("a CSV without user and email columns accepted")
	}
	write(t, p, "{")
	if _, err := LoadPlan(p); err == nil {
		t.Fatal("bad plan accepted")
	}
}
