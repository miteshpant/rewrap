package compliance

import (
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
	return nil
}

func (x *Extension) input() (Input, []*scan.Result, error) {
	results, sums, err := x.s.LatestResults()
	if err != nil {
		return Input{}, nil, err
	}
	ps, err := x.s.Policies()
	if err != nil {
		return Input{}, nil, err
	}
	in := Input{Sources: sums, Policies: ps}
	for _, r := range results {
		in.Findings = append(in.Findings, r.Findings...)
	}
	return in, results, nil
}

func (x *Extension) report(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	in, _, err := x.input()
	if err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	rep, err := Evaluate(r.PathValue("pack"), in)
	if err != nil {
		server.WriteError(w, 404, err.Error())
		return
	}
	x.s.Audit(p.Name, "compliance.report", rep.Pack.ID, "")
	if r.URL.Query().Get("format") == "html" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		HTML(w, rep)
		return
	}
	server.WriteJSON(w, 200, rep)
}

func (x *Extension) cbom(w http.ResponseWriter, _ *http.Request, p *api.Principal) {
	_, results, err := x.input()
	if err != nil {
		server.WriteError(w, 500, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/vnd.cyclonedx+json")
	w.Header().Set("Content-Disposition", `attachment; filename="rewrap-cbom.cdx.json"`)
	cbom.Write(w, results...)
	x.s.Audit(p.Name, "cbom.export", "", "")
}
