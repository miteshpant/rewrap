package plan

import (
	"sort"
	"strings"
)

// A scope limits a person to some systems: those listed by ID and those of
// the listed business units. ScopeMatcher answers, for a location, whether
// it is theirs.
type ScopeMatcher struct {
	in      map[string]bool
	systems []System
	key     string
}

// NewScopeMatcher resolves a scope against the configured systems. IDs or
// business units that match nothing simply grant nothing.
func NewScopeMatcher(systemIDs, businessUnits []string, systems []System) *ScopeMatcher {
	ids := map[string]bool{}
	for _, id := range systemIDs {
		ids[id] = true
	}
	units := map[string]bool{}
	for _, u := range businessUnits {
		units[strings.ToLower(strings.TrimSpace(u))] = true
	}
	m := &ScopeMatcher{in: map[string]bool{}, systems: systems}
	var keys []string
	for _, s := range systems {
		if ids[s.ID] || (s.BusinessUnit != "" && units[strings.ToLower(strings.TrimSpace(s.BusinessUnit))]) {
			m.in[s.ID] = true
			keys = append(keys, s.ID)
		}
	}
	sort.Strings(keys)
	m.key = strings.Join(keys, ",")
	return m
}

// Key names the systems in scope, for caches.
func (m *ScopeMatcher) Key() string { return m.key }

// Systems returns the systems in scope.
func (m *ScopeMatcher) Systems() []System {
	var out []System
	for _, s := range m.systems {
		if m.in[s.ID] {
			out = append(out, s)
		}
	}
	return out
}

// Has reports whether a system is in scope.
func (m *ScopeMatcher) Has(id string) bool { return m.in[id] }

// Finding reports whether a finding at loc (from a scan run on host) is in
// scope: its accountable system, or one it is shared with, is in scope.
func (m *ScopeMatcher) Finding(loc, host string) bool {
	if len(m.in) == 0 {
		return false
	}
	mt := MatchAllOn(loc, host, m.systems)
	if mt.System == nil {
		return false
	}
	if m.in[mt.System.ID] {
		return true
	}
	for _, s := range mt.Shared {
		if m.in[s.ID] {
			return true
		}
	}
	return false
}

// Reaches reports whether anything in scope lies at or under loc: loc
// itself is in scope, or an in-scope system's location pattern is inside it,
// or (for a local path) an in-scope system claims the host it is on. It
// decides which sources and agents a person sees and may scan.
func (m *ScopeMatcher) Reaches(loc, host string) bool {
	if !normalLoc(loc) {
		return false
	}
	if m.Finding(loc, host) {
		return true
	}
	for _, s := range m.systems {
		if !m.in[s.ID] {
			continue
		}
		for _, p := range s.Patterns {
			switch {
			case strings.HasPrefix(p, "host:"):
				if ok, _ := matchesOn(p, loc, host); ok {
					return true
				}
			case strings.HasPrefix(p, "bucket:"):
				if b, ok := strings.CutPrefix(loc, "s3://"); ok {
					name, _, _ := strings.Cut(b, "/")
					if ok, _ := matchesOn(p, "s3://"+name+"/", host); ok {
						return true
					}
				}
			default:
				// Under loc, not beside it: /srv/pay does not reach
				// /srv/payroll (QA SRV-1).
				if prefixAtBoundary(literalPrefix(p), loc) {
					return true
				}
			}
		}
	}
	return false
}

// Covers reports whether everything at or under loc is in scope, so a
// person may change it (a migration rewrites every file under loc): loc's
// system is in scope, it is shared with no system outside the scope, and no
// system outside the scope claims anything under it.
func (m *ScopeMatcher) Covers(loc, host string) bool {
	if !normalLoc(loc) {
		return false
	}
	mt := MatchAllOn(loc, host, m.systems)
	if mt.System == nil && !strings.HasSuffix(loc, "/") {
		mt = MatchAllOn(loc+"/", host, m.systems) // a folder named without its slash
	}
	if mt.System == nil || !m.in[mt.System.ID] {
		return false
	}
	for _, s := range mt.Shared {
		if !m.in[s.ID] {
			return false
		}
	}
	for _, s := range m.systems {
		if m.in[s.ID] {
			continue
		}
		for _, p := range s.Patterns {
			if strings.HasPrefix(p, "host:") || strings.HasPrefix(p, "bucket:") {
				// A host or bucket pattern claims loc's children only if it
				// claims loc itself, which MatchAllOn has weighed.
				continue
			}
			lit := literalPrefix(p)
			wild := lit != p
			switch {
			case strings.HasPrefix(lit, loc) && lit != loc:
				return false // a more specific claim inside loc
			case wild && (lit == "" || strings.HasPrefix(loc, lit)):
				return false // a glob that may claim something under loc
			}
		}
	}
	return true
}

// literalPrefix is a pattern up to its first wildcard.
func literalPrefix(p string) string {
	if i := strings.IndexAny(p, "*?"); i >= 0 {
		return p[:i]
	}
	return p
}

func normalLoc(loc string) bool { return NormalLocation(loc) }

// NormalLocation reports whether loc is written in its one normal form, so
// that it cannot pass as another place when locations are compared as text:
// no "." or ".." parts and no empty parts ("/srv/./x", "/srv//x" and
// "/srv/x/.." are refused), a trailing separator allowed. After a
// scheme://host the path is split on "/"; a local path is split on "/" and,
// for Windows, "\" too (a UNC path's leading "\\" is allowed).
func NormalLocation(loc string) bool {
	rest, seps := loc, "/\\"
	if i := strings.Index(loc, "://"); i >= 0 {
		rest, seps = loc[i+3:], "/"
		j := strings.IndexByte(rest, '/')
		if j < 0 {
			return true // scheme://host alone
		}
		rest = rest[j:]
	} else if strings.HasPrefix(loc, `\\`) {
		rest = loc[1:] // UNC: \\server\share
	}
	body := strings.TrimRight(rest, seps)
	if body == "" {
		return true
	}
	start := 0
	for i := 0; i <= len(body); i++ {
		if i < len(body) && !strings.ContainsRune(seps, rune(body[i])) {
			continue
		}
		part := body[start:i]
		if part == "." || part == ".." || (part == "" && start > 0) {
			return false
		}
		start = i + 1
	}
	return true
}
