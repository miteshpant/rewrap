// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/miteshpant/rewrap/server/api"
)

// The first-run wizard in the web UI keeps its state in settings: the
// organization's name and whether setup was finished (or skipped).
const (
	settingOrgName   = "org_name"
	settingSetupDone = "setup_done"
)

func (s *Server) setupStatus() (api.Setup, error) {
	var st api.Setup
	var err error
	if st.OrgName, err = s.setting(settingOrgName); err != nil {
		return st, err
	}
	done, err := s.setting(settingSetupDone)
	if err != nil {
		return st, err
	}
	st.Completed = done == "1"
	agents, err := s.agents()
	if err != nil {
		return st, err
	}
	st.Agents = len(agents)
	for _, a := range agents {
		if a.Online {
			st.AgentsOnline++
		}
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM scans`).Scan(&st.Scans); err != nil {
		return st, err
	}
	return st, nil
}

func (s *Server) getSetup(w http.ResponseWriter, _ *http.Request, p *api.Principal) {
	st, err := s.setupStatus()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	sc, err := s.ScoperFor(p)
	if err != nil {
		writeErr(w, 403, err.Error())
		return
	}
	if sc != nil {
		// Organization-wide totals are not a scoped person's to see.
		agents, err := s.visibleAgents(sc)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		st.Agents, st.AgentsOnline = len(agents), 0
		for _, a := range agents {
			if a.Online {
				st.AgentsOnline++
			}
		}
		scans, err := s.scopedScans(sc)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		st.Scans = len(scans)
	}
	writeJSON(w, 200, st)
}

func (s *Server) putSetup(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	var in struct {
		OrgName   *string `json:"org_name"`
		Completed *bool   `json:"completed"`
	}
	if err := readJSON(r, &in, 1<<12); err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	if in.OrgName != nil {
		name := strings.TrimSpace(*in.OrgName)
		if name == "" || utf8.RuneCountInString(name) > 100 || strings.ContainsAny(name, "\r\n\t") {
			writeErr(w, 400, "organization name must be 1 to 100 characters on one line")
			return
		}
		if err := s.setSetting(settingOrgName, name); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		s.Audit(api.Actor(p), "setup.org_name", "", name)
	}
	if in.Completed != nil {
		v := "0"
		if *in.Completed {
			v = "1"
		}
		if err := s.setSetting(settingSetupDone, v); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		s.Audit(api.Actor(p), "setup.completed", "", v)
	}
	s.getSetup(w, r, p)
}
