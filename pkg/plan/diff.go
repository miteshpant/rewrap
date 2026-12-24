// SPDX-License-Identifier: FSL-1.1-ALv2

package plan

import (
	"fmt"
	"slices"
	"strings"
)

// maxDiffLines bounds a configuration diff, so an audit entry stays small.
const maxDiffLines = 200

// DiffConfig describes, one line per change, how a planning configuration
// changed: systems, exceptions and vendors added, removed or changed, with
// the values that changed. Exceptions are described in full (pattern,
// reason, approver, expiry, ticket): accepting a risk is a decision an
// audit trail must show, not only count.
func DiffConfig(old, cur *Config) []string {
	if old == nil {
		old = &Config{}
	}
	if cur == nil {
		cur = &Config{}
	}
	var out []string
	add := func(format string, a ...any) {
		if len(out) < maxDiffLines {
			out = append(out, fmt.Sprintf(format, a...))
		} else if len(out) == maxDiffLines {
			out = append(out, "… more changes not listed")
		}
	}
	if old.Organization != cur.Organization {
		add("organization: %q → %q", old.Organization, cur.Organization)
	}
	// Exceptions first: they hide findings.
	oldEx := map[string]Exception{}
	for _, e := range old.Exceptions {
		oldEx[e.ID] = e
	}
	curEx := map[string]bool{}
	for _, e := range cur.Exceptions {
		curEx[e.ID] = true
		o, ok := oldEx[e.ID]
		if !ok {
			add("exception %q added: %s", e.ID, describeException(e))
			continue
		}
		if ch := changes([][3]string{{"pattern", o.Pattern, e.Pattern}, {"reason", o.Reason, e.Reason}, {"approver", o.Approver, e.Approver},
			{"expires", o.Expires, e.Expires}, {"ticket", o.Ticket, e.Ticket}}); ch != "" {
			add("exception %q changed: %s", e.ID, ch)
		}
	}
	for _, e := range old.Exceptions {
		if !curEx[e.ID] {
			add("exception %q removed (was %s)", e.ID, describeException(e))
		}
	}
	oldSys := map[string]System{}
	for _, s := range old.Systems {
		oldSys[s.ID] = s
	}
	curSys := map[string]bool{}
	for _, s := range cur.Systems {
		curSys[s.ID] = true
		o, ok := oldSys[s.ID]
		if !ok {
			add("system %q added: owner %q, patterns %s", s.ID, s.Owner, strings.Join(s.Patterns, ", "))
			continue
		}
		ch := changes([][3]string{{"name", o.Name, s.Name}, {"owner", o.Owner, s.Owner}, {"team", o.Team, s.Team}, {"business_unit", o.BusinessUnit, s.BusinessUnit},
			{"classification", o.Classification, s.Classification}, {"secrecy_years", fmt.Sprint(o.SecrecyYears), fmt.Sprint(s.SecrecyYears)},
			{"exposure", o.Exposure, s.Exposure}, {"target_date", o.TargetDate, s.TargetDate}, {"platform", fmt.Sprint(o.Platform), fmt.Sprint(s.Platform)},
			{"fisma_id", o.FISMAID, s.FISMAID}, {"fips199", o.FIPS199, s.FIPS199}, {"hva", o.HVA, s.HVA}, {"pqc_support", o.PQCSupport, s.PQCSupport},
			{"source", o.Source, s.Source}})
		if p := patternChanges(o.Patterns, s.Patterns); p != "" {
			ch = strings.TrimPrefix(ch+"; "+p, "; ")
		}
		if ch != "" {
			add("system %q changed: %s", s.ID, ch)
		}
	}
	for _, s := range old.Systems {
		if !curSys[s.ID] {
			add("system %q removed (owner %q)", s.ID, s.Owner)
		}
	}
	oldV := map[string]Vendor{}
	for _, v := range old.Vendors {
		oldV[v.ID] = v
	}
	curV := map[string]bool{}
	for _, v := range cur.Vendors {
		curV[v.ID] = true
		o, ok := oldV[v.ID]
		if !ok {
			add("vendor %q added: status %q", v.ID, v.Status)
			continue
		}
		if ch := changes([][3]string{{"name", o.Name, v.Name}, {"status", o.Status, v.Status}, {"due_date", o.DueDate, v.DueDate},
			{"evidence", o.Evidence, v.Evidence}, {"last_reviewed", o.LastReviewed, v.LastReviewed}, {"roadmap", o.Roadmap, v.Roadmap}}); ch != "" {
			add("vendor %q changed: %s", v.ID, ch)
		}
		if p := patternChanges(o.Patterns, v.Patterns); p != "" {
			add("vendor %q changed: %s", v.ID, p)
		}
	}
	for _, v := range old.Vendors {
		if !curV[v.ID] {
			add("vendor %q removed", v.ID)
		}
	}
	return out
}

func describeException(e Exception) string {
	s := fmt.Sprintf("pattern %q, approver %q, expires %s, reason %q", e.Pattern, e.Approver, e.Expires, e.Reason)
	if e.Ticket != "" {
		s += fmt.Sprintf(", ticket %q", e.Ticket)
	}
	return s
}

// changes lists the fields whose values differ, as name "old" → "new".
func changes(fields [][3]string) string {
	var parts []string
	for _, f := range fields {
		if f[1] != f[2] {
			parts = append(parts, fmt.Sprintf("%s %q → %q", f[0], f[1], f[2]))
		}
	}
	return strings.Join(parts, "; ")
}

// patternChanges lists patterns added and removed.
func patternChanges(old, cur []string) string {
	var added, removed []string
	for _, p := range cur {
		if !slices.Contains(old, p) {
			added = append(added, p)
		}
	}
	for _, p := range old {
		if !slices.Contains(cur, p) {
			removed = append(removed, p)
		}
	}
	var parts []string
	if len(added) > 0 {
		parts = append(parts, "patterns added "+strings.Join(added, ", "))
	}
	if len(removed) > 0 {
		parts = append(parts, "patterns removed "+strings.Join(removed, ", "))
	}
	return strings.Join(parts, "; ")
}
