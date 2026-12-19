// SPDX-License-Identifier: FSL-1.1-ALv2

// Package finder lists what should be scanned, as a source list
// (spec/SOURCES-v1.md), from records an organization already keeps:
// kubeconfig files, network and firewall logs, CMDB exports. It only reads:
// it connects to nothing it lists and holds no keys.
package finder

import (
	"fmt"
	"sort"
	"time"

	"github.com/miteshpant/rewrap/pkg/sources"
)

// Finder collects sources from several discoveries, once each.
type Finder struct {
	list    []sources.Source
	index   map[string]int // type + location → position
	skipped []string
	notes   []string
}

// New returns an empty finder.
func New() *Finder { return &Finder{index: map[string]int{}} }

// Add records a source. A source already found (same type and location)
// keeps what it has and gains what it lacks: a system, an owner, labels, and
// every discovery that found it, so a CMDB entry seen in traffic says both.
// A source that fails validation is skipped with the reason.
func (f *Finder) Add(s sources.Source) bool {
	if err := s.Validate(); err != nil {
		f.Skip(fmt.Sprintf("%s %s: %v", s.Type, s.Location, err))
		return false
	}
	key := s.Type + "\x00" + s.Location
	if i, ok := f.index[key]; ok {
		have := &f.list[i]
		if have.System == "" {
			have.System = s.System
		}
		if have.Owner == "" {
			have.Owner = s.Owner
		}
		for k, v := range s.Labels {
			if have.Labels == nil {
				have.Labels = map[string]string{}
			}
			if _, set := have.Labels[k]; !set && len(have.Labels) < 32 {
				have.Labels[k] = v
			}
		}
		if s.FoundBy != "" && !contains(have.FoundBy, s.FoundBy) {
			have.FoundBy += "," + s.FoundBy
		}
		return false
	}
	f.index[key] = len(f.list)
	f.list = append(f.list, s)
	return true
}

func contains(list, item string) bool {
	for start := 0; start <= len(list); {
		end := start
		for end < len(list) && list[end] != ',' {
			end++
		}
		if list[start:end] == item {
			return true
		}
		start = end + 1
	}
	return false
}

// Skip records something that was not turned into a source, and why.
func (f *Finder) Skip(reason string) { f.skipped = append(f.skipped, reason) }

// Note records something worth knowing that did not stop a source.
func (f *Finder) Note(msg string) { f.notes = append(f.notes, msg) }

// Notes lists the notes.
func (f *Finder) Notes() []string { return f.notes }

// Skipped lists what was not turned into a source.
func (f *Finder) Skipped() []string { return f.skipped }

// Counts returns the number of sources of each type.
func (f *Finder) Counts() map[string]int {
	c := map[string]int{}
	for _, s := range f.list {
		c[s.Type]++
	}
	return c
}

// List returns the sources found, as a source list.
func (f *Finder) List(generator string) *sources.List {
	out := make([]sources.Source, len(f.list))
	copy(out, f.list)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		return out[i].Location < out[j].Location
	})
	return &sources.List{Version: sources.Version, Generator: generator, Generated: time.Now().UTC().Truncate(time.Second), Sources: out}
}
