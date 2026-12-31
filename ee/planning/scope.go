// SPDX-License-Identifier: FSL-1.1-ALv2

package planning

import (
	"iter"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/plan"
	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/server"
	"github.com/miteshpant/rewrap/server/api"
)

// The migration plan's systems define what a scoped person can reach. The
// server asks this extension to resolve scopes, and the plan, trends and
// configuration views show such a person only their systems.

type scoper struct {
	*plan.ScopeMatcher
	key string
}

// Key includes the configuration, so cached views follow edits to systems.
func (s scoper) Key() string { return s.key }

func (x *Extension) resolveScope(sc *api.Scope) (server.Scoper, error) {
	c, err := x.config()
	if err != nil {
		return nil, err
	}
	m := plan.NewScopeMatcher(sc.Systems, sc.BusinessUnits, c.Systems)
	return scoper{m, m.Key() + "|" + configKey(c, time.Time{})}, nil
}

// scopeFor returns, for a scoped principal, their matcher and the
// configuration narrowed to their systems; nil for the whole organization.
func (x *Extension) scopeFor(p *api.Principal, c *plan.Config) (*plan.ScopeMatcher, *plan.Config) {
	if p == nil || p.Scope == nil {
		return nil, c
	}
	m := plan.NewScopeMatcher(p.Scope.Systems, p.Scope.BusinessUnits, c.Systems)
	n := &plan.Config{Organization: c.Organization, Systems: m.Systems(), TrafficMinShare: c.TrafficMinShare}
	if n.Systems == nil {
		n.Systems = []plan.System{}
	}
	for _, e := range c.Exceptions {
		if m.Reaches(literal(e.Pattern), "") {
			n.Exceptions = append(n.Exceptions, e)
		}
	}
	return m, n
}

func literal(p string) string {
	if i := strings.IndexAny(p, "*?"); i >= 0 {
		return p[:i]
	}
	return p
}

// inScope yields each result with only the findings in scope.
func inScope(results iter.Seq[*scan.Result], m *plan.ScopeMatcher) iter.Seq[*scan.Result] {
	if m == nil {
		return results
	}
	return func(yield func(*scan.Result) bool) {
		for r := range results {
			cp := *r
			cp.Findings = nil
			for _, f := range r.Findings {
				if m.Finding(f.Location, r.Host) {
					cp.Findings = append(cp.Findings, f)
				}
			}
			if len(cp.Findings) == 0 {
				continue
			}
			if !yield(&cp) {
				return
			}
		}
	}
}
