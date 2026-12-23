// SPDX-License-Identifier: FSL-1.1-ALv2

package agentwatch

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Owner says who answers for an agent: the person who runs it, and the
// system (application) the machine or its folders belong to, with that
// system's owner.
type Owner struct {
	// Person is the user's identity (an email from the people file, or
	// from the control plane's directory), or "" when unknown.
	Person string `json:"person,omitempty"`
	Name   string `json:"name,omitempty"`
	// System is the planning file's system for this machine or folder.
	System      string `json:"system,omitempty"`
	SystemName  string `json:"system_name,omitempty"`
	SystemOwner string `json:"system_owner,omitempty"`
	Team        string `json:"team,omitempty"`
	// Known is false when neither a person nor a system owner is known:
	// an unowned agent.
	Known bool     `json:"known"`
	Why   []string `json:"why,omitempty"`
}

// Person is one entry of a people file: an OS account and who it is.
type Person struct {
	User  string `json:"user"`
	Email string `json:"email"`
	Name  string `json:"name,omitempty"`
}

// System is the part of a planning file's system agentwatch uses
// (docs/planning.md): read here so rewrap-agentwatch links no planning or
// scanning code.
type System struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Owner    string   `json:"owner,omitempty"`
	Team     string   `json:"team,omitempty"`
	Patterns []string `json:"patterns"`
}

// LoadPlan reads the systems of a planning file (plan.json).
func LoadPlan(path string) ([]System, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c struct {
		Systems []System `json:"systems"`
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%s: not a planning file: %v", path, err)
	}
	return c.Systems, nil
}

// LoadPeople reads a people file: CSV with a header naming user, email
// and (optionally) name columns, or a JSON list of {user, email, name}.
func LoadPeople(path string) ([]Person, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if t := bytes.TrimSpace(b); len(t) > 0 && t[0] == '[' {
		var out []Person
		if err := json.Unmarshal(t, &out); err != nil {
			return nil, fmt.Errorf("%s: %v", path, err)
		}
		return out, nil
	}
	rows, err := csv.NewReader(bytes.NewReader(b)).ReadAll()
	if err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	if len(rows) == 0 {
		return nil, nil
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		col[strings.ToLower(strings.TrimSpace(h))] = i
	}
	u, okU := col["user"]
	e, okE := col["email"]
	if !okU || !okE {
		return nil, fmt.Errorf("%s: the first row must name the columns user and email (and optionally name)", path)
	}
	n, okN := col["name"]
	var out []Person
	for _, r := range rows[1:] {
		if len(r) <= u || len(r) <= e {
			continue
		}
		p := Person{User: strings.TrimSpace(r[u]), Email: strings.TrimSpace(r[e])}
		if okN && len(r) > n {
			p.Name = strings.TrimSpace(r[n])
		}
		out = append(out, p)
	}
	return out, nil
}

// owner works out who answers for an agent.
func owner(a *Agent, host string, people []Person, systems []System) Owner {
	o := Owner{}
	for _, p := range people {
		if strings.EqualFold(p.User, a.User) || strings.EqualFold(p.User, host+"/"+a.User) {
			o.Person, o.Name = p.Email, p.Name
			o.Why = append(o.Why, "people file: "+p.User)
			break
		}
	}
	if s, why := systemFor(a, host, systems); s != nil {
		o.System, o.SystemName, o.SystemOwner, o.Team = s.ID, s.Name, s.Owner, s.Team
		o.Why = append(o.Why, why)
	}
	o.Known = o.Person != "" || o.SystemOwner != "" || o.Team != ""
	return o
}

// systemFor returns the system whose patterns match the machine
// (host:NAME) or the agent's home or extra folders (a location prefix or
// glob). A host match wins.
func systemFor(a *Agent, host string, systems []System) (*System, string) {
	for i, s := range systems {
		for _, p := range s.Patterns {
			if h, ok := strings.CutPrefix(p, "host:"); ok && globMatch(strings.ToLower(h), strings.ToLower(host)) {
				return &systems[i], "planning file: " + p
			}
		}
	}
	paths := append([]string{a.Home}, a.Capabilities.ExtraDirs...)
	for i, s := range systems {
		for _, p := range s.Patterns {
			if strings.Contains(p, ":") && !filepath.IsAbs(p) {
				continue // host:, bucket:, s3://
			}
			for _, x := range paths {
				if x != "" && locMatch(p, x) {
					return &systems[i], "planning file: " + p
				}
			}
		}
	}
	return nil, ""
}

func globMatch(pat, s string) bool {
	if !strings.ContainsAny(pat, "*?") {
		return pat == s
	}
	m, _ := regexp.MatchString("^"+strings.ReplaceAll(globRe(pat), "[^/]*", ".*")+"$", s)
	return m
}

// locMatch matches a planning pattern to a folder the way the planning
// file does: a prefix, or a glob with * and ?.
func locMatch(pat, p string) bool {
	pat, p = filepath.ToSlash(pat), filepath.ToSlash(p)
	if strings.ContainsAny(pat, "*?") {
		m, _ := regexp.MatchString("^"+globRe(pat)+"(/|$)", p)
		return m
	}
	return p == strings.TrimSuffix(pat, "/") || strings.HasPrefix(p, strings.TrimSuffix(pat, "/")+"/")
}
