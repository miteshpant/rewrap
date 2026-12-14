package compliance

import (
	"fmt"
	"net/http"

	"github.com/miteshpant/rewrap/pkg/cbom"
	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/server"
	"github.com/miteshpant/rewrap/server/api"
)

// Extension adds compliance reports and the organization-wide CBOM.
type Extension struct{ s *server.Server }

// Name implements server.Extension.
func (*Extension) Name() string { return "compliance" }

// Register implements server.Extension.
func (x *Extension) Register(s *server.Server) error {
	x.s = s
	s.Route("GET /api/v1/ee/compliance", api.RoleViewer, func(w http.ResponseWriter, _ *http.Request, _ *api.Principal) {
		server.WriteJSON(w, 200, Packs())
	})
	s.Route("GET /api/v1/ee/compliance/{pack}", api.RoleViewer, x.report)
	s.Route("GET /api/v1/ee/cbom", api.RoleViewer, x.cbom)
	s.OnRefresh(func() { x.input() })
	return nil
}

// CBOMLimit is the most findings an organization-wide CBOM lists: it has a
// component per file, so beyond this export each source's CBOM instead
// (the scan's report, format=cyclonedx).
const CBOMLimit = 1_000_000

// input counts the latest findings by every check, cached until the
// inventory changes.
func (x *Extension) input() (Input, error) {
	ps, err := x.s.Policies()
	if err != nil {
		return Input{}, err
	}
	v, _, _, err := x.s.Analyze("compliance", "", func(l *server.Latest) (any, error) {
		c := Count(func(yield func(scan.Finding) bool) {
			for r := range l.Results() {
				for _, f := range r.Findings {
					if !yield(f) {
						return
					}
				}
			}
		})
		return &counted{c, l.Sources}, nil
	})
	if err != nil {
		return Input{}, err
	}
	c := v.(*counted)
	// A copy: evaluation adds the policy-dependent count.
	counts := &Counts{Findings: c.counts.Findings, Matched: map[string]Matched{}, RWPByPolicy: c.counts.RWPByPolicy}
	for k, m := range c.counts.Matched {
		counts.Matched[k] = m
	}
	return Input{Sources: c.sources, Policies: ps, Counts: counts}, nil
}

type counted struct {
	counts  *Counts
	sources []api.ScanSummary
}

func (x *Extension) report(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	in, err := x.input()
	if err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	rep, err := Evaluate(r.PathValue("pack"), in)
	if err != nil {
		server.WriteError(w, 404, err.Error())
		return
	}
	x.s.AuditRead(p, "compliance.report", rep.Pack.ID)
	if r.URL.Query().Get("format") == "html" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		HTML(w, rep)
		return
	}
	server.WriteJSON(w, 200, rep)
}

func (x *Extension) cbom(w http.ResponseWriter, _ *http.Request, p *api.Principal) {
	l, err := x.s.Latest()
	if err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	n := 0
	for _, s := range l.Sources {
		n += s.Findings
	}
	if n > CBOMLimit {
		server.WriteError(w, 413, fmt.Sprintf("the inventory has %d findings: an organization-wide CBOM lists one component per file, so export each source's CBOM instead (GET /api/v1/scans/{id}/report?format=cyclonedx)", n))
		return
	}
	var results []*scan.Result
	x.s.Heavy(func() {
		for r := range l.Results() {
			results = append(results, r)
		}
	})
	if l.Err != nil {
		server.WriteError(w, 500, l.Err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/vnd.cyclonedx+json")
	w.Header().Set("Content-Disposition", `attachment; filename="rewrap-cbom.cdx.json"`)
	cbom.Write(w, results...)
	x.s.AuditRead(p, "cbom.export", "")
}
