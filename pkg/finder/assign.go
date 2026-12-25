// SPDX-License-Identifier: FSL-1.1-ALv2

package finder

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/miteshpant/rewrap/pkg/sources"
)

// AgentSpec says what one agent can reach: every label must match the
// source's label of the same name, and Types, when set, limits the source
// types it takes.
type AgentSpec struct {
	Name   string            `json:"name"`
	Labels map[string]string `json:"labels,omitempty"`
	Types  []string          `json:"types,omitempty"`
}

// Unassigned names the list of sources no agent reaches; no agent can
// have that name.
const Unassigned = "unassigned"

var agentNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ReadAgents reads {"agents": [...]}. Every agent must name what it reaches
// (labels or types), so none silently takes everything.
func ReadAgents(path string) ([]AgentSpec, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var f struct {
		Agents []AgentSpec `json:"agents"`
	}
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("agents %s: %w", path, err)
	}
	seen := map[string]bool{}
	var errs []error
	for i, a := range f.Agents {
		switch {
		case !agentNameRe.MatchString(a.Name):
			errs = append(errs, fmt.Errorf("agents[%d]: name %q: letters, digits and ._- only, at most 64", i, a.Name))
		case strings.EqualFold(a.Name, Unassigned):
			// Its list would be overwritten by the list of sources no
			// agent reaches.
			errs = append(errs, fmt.Errorf("agents[%d]: name %q is kept for the sources no agent reaches; choose another", i, a.Name))
		case seen[strings.ToLower(a.Name)]:
			// Names differing only in case are one file on macOS and Windows.
			errs = append(errs, fmt.Errorf("agents[%d]: name %q used twice (names are compared without case)", i, a.Name))
		case len(a.Labels) == 0 && len(a.Types) == 0:
			errs = append(errs, fmt.Errorf("agents[%d] (%s): say what it reaches with labels or types", i, a.Name))
		}
		seen[strings.ToLower(a.Name)] = true
	}
	if len(f.Agents) == 0 {
		errs = append(errs, errors.New("agents: none listed"))
	}
	return f.Agents, errors.Join(errs...)
}

func (a AgentSpec) takes(s sources.Source) bool {
	ok := false
	for _, t := range sources.AgentTypes {
		if s.Type == t {
			ok = true
		}
	}
	if !ok {
		return false
	}
	if len(a.Types) > 0 {
		ok = false
		for _, t := range a.Types {
			if s.Type == t {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	for k, v := range a.Labels {
		if s.Labels[k] != v {
			return false
		}
	}
	return true
}

// Assign splits a source list into one list per agent: each source goes to
// the first agent (in file order) that can reach it, or to every such agent
// with all. Sources no agent can reach, including types agents do not scan,
// are returned as unassigned. Each list is installed on its agent by an
// administrator (source_lists in agent.json): the server never widens what
// an agent touches.
func Assign(l *sources.List, agents []AgentSpec, all bool) (map[string]*sources.List, *sources.List) {
	out := map[string]*sources.List{}
	for _, a := range agents {
		out[a.Name] = &sources.List{Version: sources.Version, Generator: l.Generator, Generated: l.Generated}
	}
	un := &sources.List{Version: sources.Version, Generator: l.Generator, Generated: l.Generated}
	for _, s := range l.Sources {
		placed := false
		for _, a := range agents {
			if a.takes(s) {
				out[a.Name].Sources = append(out[a.Name].Sources, s)
				placed = true
				if !all {
					break
				}
			}
		}
		if !placed {
			un.Sources = append(un.Sources, s)
		}
	}
	return out, un
}
