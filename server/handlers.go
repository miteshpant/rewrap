// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"bufio"
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/plan"
	"github.com/miteshpant/rewrap/pkg/policy"
	"github.com/miteshpant/rewrap/pkg/report"
	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/pkg/store"
	"github.com/miteshpant/rewrap/server/api"
)

//go:embed ui
var uiFS embed.FS

func (s *Server) routes() {
	ui, _ := fs.Sub(uiFS, "ui")
	s.mux.Handle("GET /", http.FileServerFS(ui))
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		if err := s.db.Ping(); err != nil {
			writeErr(w, 503, "database unavailable")
			return
		}
		if e, _ := s.auditErr.Load().(string); e != "" {
			writeJSON(w, 503, map[string]string{"status": "degraded", "audit": "audit log writes are failing: " + e})
			return
		}
		writeJSON(w, 200, map[string]string{"status": "ok"})
	})
	s.mux.HandleFunc("GET /api/v1/info", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{"name": "rewrap", "extensions": s.ext})
	})

	// Users.
	s.RouteScoped("GET /api/v1/me", api.RoleViewer, func(w http.ResponseWriter, _ *http.Request, p *api.Principal) { writeJSON(w, 200, p) })
	s.RouteScoped("GET /api/v1/overview", api.RoleViewer, s.overview)
	s.RouteScoped("GET /api/v1/traffic", api.RoleViewer, s.traffic)
	s.RouteScoped("GET /api/v1/setup", api.RoleViewer, s.getSetup)
	s.Route("PUT /api/v1/setup", api.RoleAdmin, s.putSetup)
	s.RouteScoped("GET /api/v1/agents", api.RoleViewer, s.listAgents)
	s.Route("POST /api/v1/agents", api.RoleAdmin, s.createAgent)
	s.Route("DELETE /api/v1/agents/{id}", api.RoleAdmin, s.deleteAgent)
	s.RouteScoped("GET /api/v1/jobs", api.RoleViewer, s.listJobs)
	s.RouteScoped("POST /api/v1/jobs", api.RoleOperator, s.createJob)
	s.RouteScoped("POST /api/v1/jobs/{id}/cancel", api.RoleOperator, s.cancelJob)
	s.RouteScoped("GET /api/v1/scans", api.RoleViewer, s.listScans)
	s.Route("POST /api/v1/scans/import", api.RoleOperator, s.importScan)
	s.RouteScoped("GET /api/v1/scans/{id}", api.RoleViewer, s.getScan)
	s.RouteScoped("GET /api/v1/scans/{id}/report", api.RoleViewer, s.scanReport)
	s.RouteScoped("GET /api/v1/inventory", api.RoleViewer, s.inventory)
	s.RouteScoped("GET /api/v1/policies", api.RoleViewer, s.getPolicies)
	s.Route("PUT /api/v1/policies", api.RoleAdmin, s.putPolicies)
	s.Route("GET /api/v1/audit", api.RoleAdmin, s.listAudit)
	s.Route("GET /api/v1/audit/verify", api.RoleAdmin, func(w http.ResponseWriter, _ *http.Request, _ *api.Principal) {
		ok, bad, err := s.VerifyAudit()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		out := map[string]any{"valid": ok, "first_invalid_seq": bad, "resealed": false}
		// A valid chain proves nothing before a re-seal: the log and its
		// head were missing then, and may have been erased (QA SRV-2).
		ts, err := s.AuditResealed()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if ts != "" {
			out["resealed"], out["resealed_at"] = true, ts
			out["note"] = "the audit log's sealed head was found missing (with the whole log, or with entries written while it was sealed) and the log was sealed again at resealed_at: entries before then may have been erased; compare with an external copy of the log"
		}
		writeJSON(w, 200, out)
	})

	// Agents.
	s.Route("POST /api/v1/agent/heartbeat", api.RoleAgent, s.heartbeat)
	s.Route("POST /api/v1/agent/jobs/claim", api.RoleAgent, s.claimJob)
	s.Route("POST /api/v1/agent/jobs/{id}/complete", api.RoleAgent, s.completeJob)
	s.Route("GET /api/v1/agent/policies", api.RoleAgent, s.getPolicies)
}

func now() string { return time.Now().UTC().Format(time.RFC3339Nano) }

func parseTime(s sql.NullString) *time.Time {
	if !s.Valid || s.String == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339Nano, s.String)
	if err != nil {
		return nil
	}
	return &t
}

// ---------------------------------------------------------------- agents

func (s *Server) createAgent(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	var in struct{ Name string }
	if err := readJSON(r, &in, 1<<16); err != nil || strings.TrimSpace(in.Name) == "" {
		writeErr(w, 400, "name is required")
		return
	}
	a := api.AgentCreated{ID: newID("ag_"), Name: strings.TrimSpace(in.Name), Token: NewToken("rwa_")}
	_, err := s.db.Exec(`INSERT INTO agents(id, name, token_hash, created) VALUES(?,?,?,?)`, a.ID, a.Name, HashToken(a.Token), now())
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			writeErr(w, 409, "an agent with this name exists")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	s.Audit(api.Actor(p), "agent.create", a.ID, a.Name)
	writeJSON(w, 201, a)
}

func (s *Server) deleteAgent(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	id := r.PathValue("id")
	res, err := s.db.Exec(`DELETE FROM agents WHERE id = ?`, id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		writeErr(w, 404, "no such agent")
		return
	}
	s.db.Exec(`UPDATE jobs SET status = ?, finished = ?, error = 'agent deleted' WHERE agent_id = ? AND status IN (?, ?)`,
		api.StatusCancelled, now(), id, api.StatusQueued, api.StatusRunning)
	s.Audit(api.Actor(p), "agent.delete", id, "")
	writeJSON(w, 200, map[string]string{"status": "deleted"})
}

func (s *Server) agents() ([]api.Agent, error) {
	rows, err := s.db.Query(`SELECT id, name, created, last_seen, COALESCE(version,''), COALESCE(hostname,''), sources, can_migrate FROM agents ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []api.Agent
	for rows.Next() {
		var a api.Agent
		var created string
		var seen sql.NullString
		var sources string
		if err := rows.Scan(&a.ID, &a.Name, &created, &seen, &a.Version, &a.Hostname, &sources, &a.CanMigrate); err != nil {
			return nil, err
		}
		a.Created, _ = time.Parse(time.RFC3339Nano, created)
		a.LastSeen = parseTime(seen)
		json.Unmarshal([]byte(sources), &a.Sources)
		if a.Sources == nil {
			a.Sources = []string{}
		}
		a.Online = a.LastSeen != nil && time.Since(*a.LastSeen) < s.cfg.OnlineFor
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Server) listAgents(w http.ResponseWriter, _ *http.Request, p *api.Principal) {
	sc, err := s.ScoperFor(p)
	if err != nil {
		writeErr(w, 403, err.Error())
		return
	}
	as, err := s.visibleAgents(sc)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if as == nil {
		as = []api.Agent{}
	}
	writeJSON(w, 200, as)
}

func (s *Server) heartbeat(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	var hb api.Heartbeat
	if err := readJSON(r, &hb, 1<<20); err != nil {
		writeErr(w, 400, "bad heartbeat")
		return
	}
	// Everything here is the agent's own say: keep it to sensible sizes, so
	// a faulty or hostile agent cannot bloat the agent list (review SRV-11).
	hb.Version, hb.Hostname = Clip(hb.Version, maxAgentVersion), Clip(hb.Hostname, maxAgentHostname)
	if len(hb.Sources) > maxAgentSources {
		writeErr(w, 400, fmt.Sprintf("an agent can report at most %d sources", maxAgentSources))
		return
	}
	for _, src := range hb.Sources {
		if len(src) > maxSourceLen {
			writeErr(w, 400, fmt.Sprintf("a source is at most %d bytes long", maxSourceLen))
			return
		}
	}
	if len(hb.Running) > maxAgentRunning {
		hb.Running = hb.Running[:maxAgentRunning]
	}
	src, _ := json.Marshal(cleanSources(hb.Sources))
	_, err := s.db.Exec(`UPDATE agents SET last_seen = ?, version = ?, hostname = ?, sources = ?, can_migrate = ? WHERE id = ?`,
		now(), hb.Version, hb.Hostname, string(src), hb.CanMigrate, p.ID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	resp := api.HeartbeatResponse{Status: "ok"}
	lease := time.Now().Add(JobLease).UTC().Format(time.RFC3339Nano)
	for _, id := range hb.Running {
		var cancel bool
		err := s.db.QueryRow(`SELECT cancel_requested FROM jobs WHERE id = ? AND agent_id = ? AND status = ?`, id, p.ID, api.StatusRunning).Scan(&cancel)
		if err != nil {
			continue // not this agent's running job
		}
		s.db.Exec(`UPDATE jobs SET lease_until = ? WHERE id = ?`, lease, id)
		if cancel {
			resp.Cancel = append(resp.Cancel, id)
		}
	}
	writeJSON(w, 200, resp)
}

// Limits on what an agent reports in a heartbeat.
const (
	maxAgentVersion  = 128
	maxAgentHostname = 255 // the longest DNS name
	maxAgentSources  = 10000
	maxSourceLen     = 4096
	maxAgentRunning  = 1000
)

func cleanSources(in []string) []string {
	out := []string{}
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, store.Redact(s)) // never store credentials
		}
	}
	return out
}

// cleanLocation reports whether loc is written in its one normal form: no
// "." or ".." parts and no empty parts (a trailing slash is allowed), after
// any scheme://host. Scope and source checks compare locations as text, so
// they must refuse other spellings of the same place.
func cleanLocation(loc string) bool {
	if loc == "" || strings.ContainsRune(loc, 0) {
		return false
	}
	return plan.NormalLocation(loc)
}

// normalSource writes a location in its normal form (see cleanLocation):
// "." and empty parts are dropped and ".." removes the part before it,
// lexically. Locations already normal are returned unchanged, so stored
// sources keep their spelling, a trailing separator included.
func normalSource(loc string) string {
	if cleanLocation(loc) {
		return loc
	}
	prefix, rest, seps := "", loc, "/\\"
	if i := strings.Index(loc, "://"); i >= 0 {
		seps = "/"
		j := strings.IndexByte(loc[i+3:], '/')
		if j < 0 {
			return loc
		}
		prefix, rest = loc[:i+3+j], loc[i+3+j:]
	}
	lead := len(rest) - len(strings.TrimLeft(rest, seps))
	keep := min(lead, 1)
	if prefix == "" && strings.HasPrefix(rest, `\\`) {
		keep = 2 // UNC: \\server\share
	}
	prefix, rest = prefix+rest[:keep], rest[lead:]
	sep := "/"
	if k := strings.IndexAny(loc, seps); k >= 0 {
		sep = loc[k : k+1]
	}
	trailing := rest != "" && strings.ContainsRune(seps, rune(rest[len(rest)-1]))
	var parts []string
	for _, p := range strings.FieldsFunc(rest, func(r rune) bool { return strings.ContainsRune(seps, r) }) {
		switch {
		case p == ".":
		case p == ".." && len(parts) > 0 && parts[len(parts)-1] != "..":
			parts = parts[:len(parts)-1]
		case p == ".." && prefix != "":
			// Above the root: stays at the root.
		default:
			parts = append(parts, p)
		}
	}
	out := prefix + strings.Join(parts, sep)
	if trailing && len(parts) > 0 {
		out += sep
	}
	if out == "" {
		return loc // "." alone: nothing better to write
	}
	return out
}

// allowed reports whether loc is one of the agent's sources or inside one.
func allowed(loc string, sources []string) bool {
	for _, s := range sources {
		base := strings.TrimRight(s, "/")
		if loc == s || loc == base || strings.HasPrefix(loc, base+"/") {
			return !strings.Contains(loc[len(base):], "/../") && !strings.HasSuffix(loc, "/..")
		}
	}
	return false
}

// ---------------------------------------------------------------- jobs

const jobCols = `j.id, j.kind, j.agent_id, COALESCE(a.name,''), j.location, COALESCE(j.policy,''), COALESCE(j.secrecy_years,0), j.header_only,
 j.status, COALESCE(j.created_by,''), j.created, j.started, j.finished, COALESCE(j.error,''), COALESCE(j.scan_id,''), COALESCE(j.counts,'')`

func scanJob(row interface{ Scan(...any) error }) (api.Job, error) {
	var j api.Job
	var created string
	var started, finished sql.NullString
	var result string
	err := row.Scan(&j.ID, &j.Kind, &j.AgentID, &j.AgentName, &j.Location, &j.Policy, &j.SecrecyYears, &j.HeaderOnly,
		&j.Status, &j.CreatedBy, &created, &started, &finished, &j.Error, &j.ScanID, &result)
	if err != nil {
		return j, err
	}
	j.Created, _ = time.Parse(time.RFC3339Nano, created)
	j.Started, j.Finished = parseTime(started), parseTime(finished)
	j.Error = Clip(j.Error, MaxJobError) // stored by versions that kept it whole
	if result != "" {
		json.Unmarshal([]byte(result), &j.Counts) // counts only: reports can be large
	}
	return j, nil
}

func (s *Server) job(id string) (api.Job, error) {
	return scanJob(s.db.QueryRow(`SELECT `+jobCols+` FROM jobs j LEFT JOIN agents a ON a.id = j.agent_id WHERE j.id = ?`, id))
}

func (s *Server) listJobs(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	s.sweepIfDue()
	sc, err := s.ScoperFor(p)
	if err != nil {
		writeErr(w, 403, err.Error())
		return
	}
	out, err := s.visibleJobs(sc, 200)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, out)
}

func (s *Server) createJob(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	var in api.JobRequest
	if err := readJSON(r, &in, 1<<16); err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	switch in.Kind {
	case api.JobScan, api.JobPlan, api.JobMigrate:
	default:
		writeErr(w, 400, "kind must be scan, plan or migrate")
		return
	}
	var sources string
	var canMigrate bool
	err := s.db.QueryRow(`SELECT sources, can_migrate FROM agents WHERE id = ?`, in.AgentID).Scan(&sources, &canMigrate)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "no such agent")
		return
	} else if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var src []string
	json.Unmarshal([]byte(sources), &src)
	if !cleanLocation(in.Location) {
		// Scope and source checks compare text, so /srv/./payroll must not
		// pass as something other than /srv/payroll.
		writeErr(w, 400, "location must be a normalized path (no ., .., empty or repeated / parts)")
		return
	}
	sc, err := s.ScoperFor(p)
	if err != nil {
		writeErr(w, 403, err.Error())
		return
	}
	if !allowed(in.Location, src) {
		if sc != nil {
			// A scoped person sees only their sources; don't list the rest.
			writeErr(w, 400, fmt.Sprintf("location %q is not one of the agent's sources", in.Location))
		} else {
			writeErr(w, 400, fmt.Sprintf("location %q is not one of the agent's sources %v", in.Location, src))
		}
		return
	}
	if sc != nil {
		// Scanning reads a source: something in it must be the person's.
		// Planning and migrating change it: all of it must be.
		host := s.agentHost(in.AgentID)
		if in.Kind == api.JobScan && !sc.Reaches(in.Location, host) {
			writeErr(w, 403, "this location is not in your applications")
			return
		}
		if in.Kind != api.JobScan && !sc.Covers(in.Location, host) {
			writeErr(w, 403, "you can plan or migrate only locations that belong wholly to your applications; "+in.Location+" holds other applications' data")
			return
		}
	}
	if in.Kind == api.JobMigrate && !canMigrate {
		writeErr(w, 400, "this agent does not allow migrations (set allow_migrate in its config)")
		return
	}
	if in.Policy != "" || in.Kind != api.JobScan {
		ps, err := s.Policies()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		name := in.Policy
		if name == "" {
			name = ps.Default
		}
		if _, ok := ps.Get(name); !ok {
			writeErr(w, 400, fmt.Sprintf("unknown policy %q", name))
			return
		}
		in.Policy = name
	}
	if in.SecrecyYears < 0 || in.SecrecyYears > 100 {
		writeErr(w, 400, "secrecy_years must be 0..100")
		return
	}
	id := newID("job_")
	_, err = s.db.Exec(`INSERT INTO jobs(id, kind, agent_id, location, policy, secrecy_years, status, created_by, created, header_only) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		id, in.Kind, in.AgentID, in.Location, in.Policy, in.SecrecyYears, api.StatusQueued, api.Actor(p), now(), in.HeaderOnly)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	detail := fmt.Sprintf("%s %s on %s", in.Kind, in.Location, in.AgentID)
	if in.Policy != "" {
		detail += " to policy " + in.Policy
	}
	s.Audit(api.Actor(p), "job.create", id, detail)
	j, _ := s.job(id)
	writeJSON(w, 201, j)
}

func (s *Server) cancelJob(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	id := r.PathValue("id")
	if sc, err := s.ScoperFor(p); err != nil {
		writeErr(w, 403, err.Error())
		return
	} else if sc != nil {
		// A scoped person may cancel their own jobs and jobs wholly on
		// their applications, not a broader job that merely reaches in.
		j, err := s.job(id)
		if err != nil || !sc.Reaches(j.Location, s.agentHost(j.AgentID)) {
			writeErr(w, 404, "no such job")
			return
		}
		if j.CreatedBy != api.Actor(p) && !sc.Covers(j.Location, s.agentHost(j.AgentID)) {
			writeErr(w, 403, "this job also covers other applications; ask an administrator to cancel it")
			return
		}
	}
	res, err := s.db.Exec(`UPDATE jobs SET status = ?, finished = ? WHERE id = ? AND status = ?`, api.StatusCancelled, now(), id, api.StatusQueued)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if n, _ := res.RowsAffected(); n == 1 {
		s.Audit(api.Actor(p), "job.cancel", id, "")
		writeJSON(w, 200, map[string]string{"status": api.StatusCancelled})
		return
	}
	// A running job: the agent learns about it with its next heartbeat and
	// stops; the job then ends as cancelled.
	res, err = s.db.Exec(`UPDATE jobs SET cancel_requested = 1 WHERE id = ? AND status = ?`, id, api.StatusRunning)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		writeErr(w, 409, "only queued or running jobs can be cancelled")
		return
	}
	s.Audit(api.Actor(p), "job.cancel", id, "requested while running")
	writeJSON(w, 202, map[string]string{"status": "cancelling"})
}

// Job leases: a claimed job belongs to its agent only while the agent keeps
// renewing it (heartbeats while working). A job whose agent stopped is
// re-queued, and failed after MaxJobAttempts lost leases.
var (
	JobLease       = 5 * time.Minute
	MaxJobAttempts = 3
)

// SweepJobs re-queues (or fails, or cancels) running jobs whose lease
// expired before now.
func (s *Server) SweepJobs(at time.Time) {
	cut := at.UTC().Format(time.RFC3339Nano)
	s.db.Exec(`UPDATE jobs SET status = ?, finished = ?, error = 'cancelled; the agent stopped responding' WHERE status = ? AND lease_until < ? AND cancel_requested = 1`,
		api.StatusCancelled, now(), api.StatusRunning, cut)
	s.db.Exec(`UPDATE jobs SET status = ?, finished = ?, error = ? WHERE status = ? AND lease_until < ? AND attempts >= ?`,
		api.StatusFailed, now(), fmt.Sprintf("the agent stopped responding %d times while running this job", MaxJobAttempts), api.StatusRunning, cut, MaxJobAttempts)
	s.db.Exec(`UPDATE jobs SET status = ?, started = NULL, lease_until = NULL WHERE status = ? AND lease_until < ?`, api.StatusQueued, api.StatusRunning, cut)
}

// sweepEvery is how often requests sweep expired job leases: at most once
// in this interval per server, however many agents poll.
const sweepEvery = 5 * time.Second

func (s *Server) sweepIfDue() {
	now := time.Now()
	last := s.sweptAt.Load()
	if now.UnixNano()-last < int64(sweepEvery) || !s.sweptAt.CompareAndSwap(last, now.UnixNano()) {
		return
	}
	s.SweepJobs(now)
}

func (s *Server) claimJob(w http.ResponseWriter, _ *http.Request, p *api.Principal) {
	s.sweepIfDue()
	tx, err := s.db.Begin()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer tx.Rollback()
	var id string
	err = tx.QueryRow(`SELECT id FROM jobs WHERE agent_id = ? AND status = ? ORDER BY created LIMIT 1`, p.ID, api.StatusQueued).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		w.WriteHeader(http.StatusNoContent)
		return
	} else if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// Only a job that is still queued is taken: when several servers share
	// the database, a concurrent claim may have won it since the SELECT.
	upd, err := tx.Exec(`UPDATE jobs SET status = ?, started = ?, lease_until = ?, attempts = attempts + 1 WHERE id = ? AND status = ?`,
		api.StatusRunning, now(), time.Now().Add(JobLease).UTC().Format(time.RFC3339Nano), id, api.StatusQueued)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if n, _ := upd.RowsAffected(); n == 0 {
		w.WriteHeader(http.StatusNoContent) // taken by another claim; the agent asks again
		return
	}
	if err := tx.Commit(); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	j, err := s.job(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, j)
}

// uploadWait is how long an upload waits for its turn before the server
// asks the agent to retry later.
var uploadWait = 30 * time.Second

// uploadSlot waits for a turn to store an upload, so a burst of large scans
// arriving together is stored a few at a time: memory stays bounded and
// the database keeps connections for everything else. It answers 503 with
// Retry-After when the wait is too long; agents retry.
//
// Besides their number, the size of the uploads stored at once is bounded
// (Config.UploadBytes): decoding and storing a scan takes several times its
// size in memory, so a few of the largest uploads together could exhaust
// it (review SRV-5). An upload larger than the budget is stored alone.
func (s *Server) uploadSlot(w http.ResponseWriter, r *http.Request, limit int64) (release func(), ok bool) {
	t := time.NewTimer(uploadWait)
	defer t.Stop()
	select {
	case s.uploads <- struct{}{}:
		size := r.ContentLength
		if size <= 0 || size > limit {
			size = limit // unknown length: assume the largest allowed
		}
		size = max(size, 64<<10)
		if s.upBytes.acquire(r.Context(), t.C, size) {
			return func() { s.upBytes.release(size); <-s.uploads }, true
		}
		<-s.uploads
	case <-t.C:
	case <-r.Context().Done():
	}
	w.Header().Set("Retry-After", fmt.Sprint(5+time.Now().UnixNano()%20))
	writeErr(w, http.StatusServiceUnavailable, "the server is storing other uploads; retry shortly")
	return nil, false
}

// byteBudget bounds the bytes of uploads being stored at once.
type byteBudget struct {
	mu   sync.Mutex
	used int64
	cap  int64
	wake chan struct{} // closed when bytes are released
}

// acquire takes n bytes of the budget, waiting until they are free (or the
// budget is unused: a larger upload goes alone), the timer fires or ctx
// ends.
func (b *byteBudget) acquire(ctx context.Context, timeout <-chan time.Time, n int64) bool {
	for {
		b.mu.Lock()
		if b.used == 0 || b.used+n <= b.cap {
			b.used += n
			b.mu.Unlock()
			return true
		}
		if b.wake == nil {
			b.wake = make(chan struct{})
		}
		wake := b.wake
		b.mu.Unlock()
		select {
		case <-wake:
		case <-timeout:
			return false
		case <-ctx.Done():
			return false
		}
	}
}

func (b *byteBudget) release(n int64) {
	b.mu.Lock()
	b.used -= n
	if b.wake != nil {
		close(b.wake)
		b.wake = nil
	}
	b.mu.Unlock()
}

// Upload size limits, in bytes of request body.
const (
	maxCompletionBytes = 128 << 20 // agents cap uploads well below this
	maxImportBytes     = 64 << 20
)

func (s *Server) completeJob(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	release, ok := s.uploadSlot(w, r, maxCompletionBytes)
	if !ok {
		return
	}
	defer release()
	id := r.PathValue("id")
	var c api.Completion
	if err := readJSON(r, &c, maxCompletionBytes); err != nil {
		writeErr(w, 400, "bad completion: "+err.Error())
		return
	}
	if c.Status != api.StatusDone && c.Status != api.StatusFailed {
		writeErr(w, 400, "status must be done or failed")
		return
	}
	// The error is free text from the agent: keep it to a readable size, so
	// a faulty or hostile agent cannot bloat job lists and the audit log.
	c.Error = Clip(c.Error, MaxJobError)
	j, err := s.job(id)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && j.AgentID != p.ID) {
		writeErr(w, 404, "no such job")
		return
	} else if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if j.Status != api.StatusRunning {
		writeErr(w, 409, "job is "+j.Status)
		return
	}
	var scanID, result string
	if c.Scan != nil {
		scanID, err = s.storeScan(j, c.Scan)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	var counts string
	if c.Migration != nil {
		b, _ := json.Marshal(c.Migration)
		result = string(b)
		cb, _ := json.Marshal(c.Migration.Counts)
		counts = string(cb)
	}
	status := c.Status
	var cancelled bool
	s.db.QueryRow(`SELECT cancel_requested FROM jobs WHERE id = ?`, id).Scan(&cancelled)
	if cancelled {
		status = api.StatusCancelled
	}
	_, err = s.db.Exec(`UPDATE jobs SET status = ?, finished = ?, error = ?, scan_id = ?, result = ?, counts = ?, lease_until = NULL WHERE id = ?`,
		status, now(), c.Error, scanID, result, counts, id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	detail := c.Status
	if c.Migration != nil {
		var parts []string
		for _, k := range []string{"done", "planned", "skipped", "failed"} {
			if n := c.Migration.Counts[k]; n > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", n, k))
			}
		}
		detail += ": " + strings.Join(parts, ", ")
	}
	if c.Error != "" {
		detail += " (" + c.Error + ")"
	}
	s.Audit(api.Actor(p), "job.complete", id, detail)
	writeJSON(w, 200, map[string]string{"status": c.Status})
}

// ImportAgent is the agent ID recorded for scans imported through the API
// (for example `rewrap libs` results from CI, or supplier CBOMs).
const ImportAgent = "import"

// ImportScan stores a scan produced outside an agent. The latest import per
// source replaces the previous one in the inventory.
func (s *Server) ImportScan(actor string, res *scan.Result) (string, error) {
	if res.Source == "" {
		return "", errors.New("scan source is required")
	}
	if strings.ContainsRune(res.Source, 0) {
		return "", errors.New("scan source must not contain NUL characters")
	}
	// Scans are kept, and replaced in the inventory, per source written as
	// text: /srv/./x and /srv/x must be one source, or every other spelling
	// would add a source and escape the limit on scans kept (review SRV-5).
	res.Source = normalSource(res.Source)
	classifyNames(res)
	if err := s.keepAgentEvidence(res); err != nil {
		return "", err
	}
	id, err := s.storeScan(api.Job{AgentID: ImportAgent, Location: res.Source}, res)
	if err == nil {
		s.Audit(actor, "scan.import", res.Source, findingsCount(len(res.Findings)))
	}
	return id, err
}

// keepAgentEvidence drops the imported findings that rate a file as less at
// risk than an agent's newest scan of it does. An import may add findings
// and raise a risk, but never make what an agent saw look fixed: otherwise
// an operator could import "safe" for a file an agent still finds at risk,
// and the source would show as fixed, with progress to match (review
// FND-7). What was dropped is said under skipped.
func (s *Server) keepAgentEvidence(res *scan.Result) error {
	if len(res.Findings) == 0 {
		return nil
	}
	// Paths are compared as written by the scanner, whatever the importer's
	// spelling: /srv/a//x.gpg and /srv/a/./x.gpg are /srv/a/x.gpg, and case
	// is ignored, so a different spelling of the same file is not a different
	// file (review PF-2). The imported finding keeps the clean spelling.
	locs := make([]string, 0, len(res.Findings))
	seen := map[string]bool{}
	for i := range res.Findings {
		res.Findings[i].Location = normalSource(res.Findings[i].Location)
		k := strings.ToLower(res.Findings[i].Location)
		if !seen[k] {
			seen[k] = true
			locs = append(locs, k)
		}
	}
	agent := map[string]algo.Risk{}
	for i := 0; i < len(locs); i += 500 {
		chunk := locs[i:min(i+500, len(locs))]
		args := []any{ImportAgent}
		for _, l := range chunk {
			args = append(args, l)
		}
		rows, err := s.db.Query(`SELECT LOWER(f.location), MAX(f.risk) FROM findings f JOIN scans s ON s.id = f.scan_id
			WHERE s.agent_id != ? AND LOWER(f.location) IN (`+strings.TrimSuffix(strings.Repeat("?,", len(chunk)), ",")+`) GROUP BY LOWER(f.location)`, args...)
		if err != nil {
			return err
		}
		for rows.Next() {
			var loc string
			var r int
			if err := rows.Scan(&loc, &r); err != nil {
				rows.Close()
				return err
			}
			agent[loc] = algo.Risk(r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
	}
	if len(agent) == 0 {
		return nil
	}
	kept := res.Findings[:0]
	dropped := 0
	for _, f := range res.Findings {
		if r, ok := agent[strings.ToLower(f.Location)]; ok && f.Risk < r {
			dropped++
			continue
		}
		kept = append(kept, f)
	}
	res.Findings = kept
	if dropped > 0 {
		// The import's own summary may still count what was dropped (a
		// claimed count above the listing is otherwise kept): it is set
		// aside, and the stored counts come from the findings kept alone
		// (review PF-1).
		res.Summary.Findings, res.Summary.QuantumVulnerable = 0, 0
		res.Summary.ByRisk, res.Summary.ByFormat, res.Summary.ByMigrate, res.Summary.TestCode = nil, nil, nil, nil
		res.Skipped = append(res.Skipped, fmt.Sprintf("%d imported finding(s) left out: they rate a file as less at risk than an agent's newest scan of it, and an import cannot mark an agent's finding fixed", dropped))
	}
	return nil
}

// classifyNames fills in what an imported scan left out when it names an
// algorithm only ({"name": "RSA-2048"}): its kind, whether it is
// quantum-vulnerable, its risk and advice, as the scanner would have
// written them. Without this the Plan page (which reclassifies names) and
// the agility drill (which reads the stored verdict) disagreed about the
// same finding (review UI-4). What the importer did say is kept; a finding
// is only ever marked more at risk, never less.
func classifyNames(res *scan.Result) {
	for i := range res.Findings {
		f := &res.Findings[i]
		for j, a := range f.Algorithms {
			if a.Kind != "" || a.Name == "" {
				continue
			}
			c := algo.Classify(a.Name)
			if c.Kind == algo.Unknown {
				// A name the classifier does not know says nothing new: the
				// importer's own fields stand, rather than becoming
				// "unknown" at medium risk (review HR-15).
				continue
			}
			c.Name = a.Name
			if a.QuantumVulnerable {
				c.QuantumVulnerable = true
			}
			c.Risk = max(c.Risk, a.Risk)
			if a.Advice != "" {
				c.Advice = a.Advice
			}
			f.Algorithms[j] = c
			if c.QuantumVulnerable {
				f.QuantumVulnerable = true
			}
			f.Risk = max(f.Risk, c.Risk)
		}
	}
}

func (s *Server) importScan(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	release, ok := s.uploadSlot(w, r, maxImportBytes)
	if !ok {
		return
	}
	defer release()
	var res scan.Result
	if err := readJSON(r, &res, maxImportBytes); err != nil {
		writeErr(w, 400, "invalid scan: "+err.Error())
		return
	}
	id, err := s.ImportScan(api.Actor(p), &res) // the immutable ID, not only a display name
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 201, map[string]string{"id": id})
}

// normalize recomputes what the server reports from the evidence itself:
// counts, score and assessment come from the listed findings, and the time
// is the server's. Clients (agents, importers) cannot forge a clean summary
// or pin a scan as "latest" with a future date.
func normalize(res *scan.Result) {
	claimed := res.Summary
	sm := scan.Summary{Objects: res.Summary.Objects, Bytes: res.Summary.Bytes, Errors: res.Summary.Errors, Incomplete: res.Summary.Incomplete,
		ByRisk: map[string]int{}, ByFormat: map[string]int{}, ByMigrate: map[string]int{}, ByStorageSSE: res.Summary.ByStorageSSE}
	for _, f := range res.Findings {
		sm.Findings++
		sm.ByRisk[f.Risk.String()]++
		sm.CountTest(f, res.Source)
		sm.ByFormat[f.Format]++
		sm.ByMigrate[f.Migrate]++
		if f.QuantumVulnerable {
			sm.QuantumVulnerable++
		}
	}
	// Counts beyond the listing (capped uploads, --min-risk) are kept, but
	// a client can only raise counts, never lower them below what it lists.
	listed := sm.Findings
	if claimed.Findings > listed {
		sm.Findings = claimed.Findings
		sm.QuantumVulnerable = max(sm.QuantumVulnerable, claimed.QuantumVulnerable)
		for _, m := range []struct{ dst, src map[string]int }{{sm.ByRisk, claimed.ByRisk}, {sm.ByFormat, claimed.ByFormat}, {sm.ByMigrate, claimed.ByMigrate}} {
			for k, v := range m.src {
				m.dst[k] = max(m.dst[k], v)
			}
		}
	}
	if sm.Objects < sm.Findings {
		sm.Objects = sm.Findings
	}
	res.Summary = sm
	res.Assessment = scan.Assess(sm, res.Truncated)
	if claimed.Findings > listed && res.Assessment == scan.AssessmentComplete {
		// Findings were counted but not listed (for example --min-risk):
		// anything judged from this upload may miss them.
		res.Assessment = scan.AssessmentPartial
	}
	res.Score = scan.Score(sm)
	if res.Assessment == scan.AssessmentNone {
		res.Score = 0
	}
	res.Finished = time.Now().UTC()
}

// finishedFormat writes scan times at a fixed width, so that comparing
// them as text (MAX, ORDER BY) orders them in time.
const finishedFormat = "2006-01-02T15:04:05.000000000Z07:00"

// nextFinished returns the time to record for a new scan of a source: now,
// or just after the source's newest stored scan when that is later. Servers
// sharing a database have their own clocks; without this, a new scan stored
// by a server whose clock is behind would not be its source's newest, and
// the inventory would keep showing the old one (review SRV-4).
func nextFinished(now time.Time, newest string) time.Time {
	now = now.UTC()
	if newest == "" {
		return now
	}
	last, err := time.Parse(time.RFC3339Nano, newest)
	if err != nil || now.After(last) && now.Format(finishedFormat) > newest {
		return now
	}
	next := last.UTC().Add(time.Microsecond)
	if next.Format(finishedFormat) <= newest {
		// Written by an earlier version in a variable-width form that
		// sorts after this one: move to the next whole second.
		next = last.UTC().Truncate(time.Second).Add(time.Second)
	}
	return next
}

func (s *Server) storeScan(j api.Job, res *scan.Result) (string, error) {
	normalize(res)
	checkCoverage(res)
	id := newID("scan_")
	sm := res.Summary
	sumJSON, _ := json.Marshal(sm)
	tx, err := s.db.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var newest sql.NullString
	if err := tx.QueryRow(`SELECT MAX(finished) FROM scans WHERE agent_id = ? AND location = ?`, j.AgentID, j.Location).Scan(&newest); err != nil {
		return "", err
	}
	// Whether an agent's previous scan of this source already found its
	// path broken, so the event is written once, when it changes.
	prevBroken := false
	if j.AgentID != ImportAgent && pathBroken(res, j.Location) && newest.Valid {
		var raw string
		if tx.QueryRow(`SELECT result FROM scans WHERE agent_id = ? AND location = ? AND finished = ?`, j.AgentID, j.Location, newest.String).Scan(&raw) == nil {
			var prev scan.Result
			if json.Unmarshal([]byte(raw), &prev) == nil {
				prevBroken = pathBroken(&prev, j.Location)
			}
		}
	}
	// The previous scan's traffic coverage, to say what changed (events).
	var prevCov *scan.TrafficCoverage
	if res.TrafficCoverage != nil && newest.Valid {
		var raw string
		if tx.QueryRow(`SELECT result FROM scans WHERE agent_id = ? AND location = ? AND finished = ?`, j.AgentID, j.Location, newest.String).Scan(&raw) == nil {
			var prev struct {
				TrafficCoverage *scan.TrafficCoverage `json:"traffic_coverage"`
			}
			if json.Unmarshal([]byte(raw), &prev) == nil {
				prevCov = prev.TrafficCoverage
			}
		}
	}
	fin := nextFinished(res.Finished, newest.String)
	res.Finished = fin
	b, err := json.Marshal(res)
	if err != nil {
		return "", err
	}
	_, err = tx.Exec(`INSERT INTO scans(id, job_id, agent_id, location, finished, score, objects, findings, qv, critical, high, result, errors, assessment, summary, indexed, host) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?)`,
		id, j.ID, j.AgentID, j.Location, fin.Format(finishedFormat), res.Score, sm.Objects, sm.Findings, sm.QuantumVulnerable,
		sm.ByRisk["critical"], sm.ByRisk["high"], string(b), sm.Errors, res.Assessment, string(sumJSON), res.Host)
	if err != nil {
		return "", err
	}
	if err := indexFindings(tx, id, res.Findings); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	s.trafficEvents(j.Location, prevCov, res.TrafficCoverage)
	s.pathCheckEvents(j, res, prevBroken)
	// The findings index holds the newest scan of each source only: the
	// inventory is built from those, and older scans keep their full result.
	// "Newest" is what the inventory reads as newest, so that scan's rows
	// are kept even if a concurrent upload stored one that sorts later.
	s.db.Exec(`DELETE FROM findings WHERE scan_id IN (SELECT s.id FROM scans s WHERE s.agent_id = ? AND s.location = ? AND NOT (`+latestCond+`))`, j.AgentID, j.Location)
	keep := s.cfg.KeepScans
	if keep <= 0 {
		keep = 100
	}
	s.db.Exec(`DELETE FROM scans WHERE agent_id = ? AND location = ? AND id NOT IN
		(SELECT id FROM scans WHERE agent_id = ? AND location = ? ORDER BY finished DESC LIMIT ?)`, j.AgentID, j.Location, j.AgentID, j.Location, keep)
	s.scheduleRefresh()
	return id, nil
}

// indexFindings writes one findings row per finding of a scan, a few
// hundred rows per statement.
func indexFindings(tx *Tx, scanID string, fs []scan.Finding) error {
	const per = 250 // rows per INSERT: 7 parameters each, well under every limit
	for start := 0; start < len(fs); start += per {
		chunk := fs[start:min(start+per, len(fs))]
		args := make([]any, 0, len(chunk)*7)
		for _, f := range chunk {
			data, err := json.Marshal(f)
			if err != nil {
				return err
			}
			hay := f.Location + " " + f.Format + " " + f.Detail
			for _, a := range f.Algorithms {
				hay += " " + a.Name
			}
			qv := 0
			if f.QuantumVulnerable {
				qv = 1
			}
			args = append(args, scanID, int(f.Risk), qv, f.Format, f.Location, strings.ToLower(hay), string(data))
		}
		q := `INSERT INTO findings(scan_id, risk, qv, format, location, search, data) VALUES ` +
			strings.TrimSuffix(strings.Repeat(`(?,?,?,?,?,?,?),`, len(chunk)), ",")
		if _, err := tx.Exec(q, args...); err != nil {
			return err
		}
	}
	return nil
}

// pruneFindings deletes index rows of scans that no longer exist or are
// no longer their source's newest. Storing a scan keeps the index that way;
// this tidies databases written by earlier versions, once.
func (s *Server) pruneFindings() error {
	_, err := s.db.Exec(`DELETE FROM findings WHERE scan_id NOT IN (SELECT s.id FROM scans s WHERE ` + latestCond + `)`)
	return err
}

// backfillFindings indexes scans stored before the findings index existed.
func (s *Server) backfillFindings() error {
	rows, err := s.db.Query(`SELECT id FROM scans WHERE indexed = 0`)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	for _, id := range ids {
		res, err := s.loadScan(id)
		if err != nil {
			s.db.Exec(`UPDATE scans SET indexed = 1 WHERE id = ?`, id) // unreadable: nothing to index
			continue
		}
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		tx.Exec(`DELETE FROM findings WHERE scan_id = ?`, id)
		if err := indexFindings(tx, id, res.Findings); err != nil {
			tx.Rollback()
			return err
		}
		tx.Exec(`UPDATE scans SET indexed = 1 WHERE id = ?`, id)
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// ---------------------------------------------------------------- scans

const scanCols = `s.id, COALESCE(s.job_id,''), s.agent_id, COALESCE(a.name,''), s.location, s.finished, s.score, s.objects, s.findings, s.qv, s.critical, s.high, s.errors, s.assessment`

func scanSummary(row interface{ Scan(...any) error }) (api.ScanSummary, error) {
	var x api.ScanSummary
	var fin string
	err := row.Scan(&x.ID, &x.JobID, &x.AgentID, &x.AgentName, &x.Location, &fin, &x.Score, &x.Objects, &x.Findings, &x.QuantumVulnerable, &x.Critical, &x.High, &x.Errors, &x.Assessment)
	x.Finished, _ = time.Parse(time.RFC3339Nano, fin)
	return x, err
}

func (s *Server) listScans(w http.ResponseWriter, _ *http.Request, p *api.Principal) {
	if sc, err := s.ScoperFor(p); err != nil {
		writeErr(w, 403, err.Error())
		return
	} else if sc != nil {
		out, err := s.scopedScans(sc)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, out)
		return
	}
	rows, err := s.db.Query(`SELECT ` + scanCols + ` FROM scans s LEFT JOIN agents a ON a.id = s.agent_id ORDER BY s.finished DESC LIMIT 500`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	out := []api.ScanSummary{}
	for rows.Next() {
		x, err := scanSummary(rows)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		out = append(out, x)
	}
	writeJSON(w, 200, out)
}

func (s *Server) loadScan(id string) (*scan.Result, error) {
	var raw string
	if err := s.db.QueryRow(`SELECT result FROM scans WHERE id = ?`, id).Scan(&raw); err != nil {
		return nil, err
	}
	var res scan.Result
	return &res, json.Unmarshal([]byte(raw), &res)
}

// loadSummary reads a scan's summary without parsing its findings (scans
// stored before the summary column existed fall back to the full result).
func (s *Server) loadSummary(id string) (scan.Summary, error) {
	var raw sql.NullString
	if err := s.db.QueryRow(`SELECT summary FROM scans WHERE id = ?`, id).Scan(&raw); err != nil {
		return scan.Summary{}, err
	}
	if raw.Valid && raw.String != "" {
		var sm scan.Summary
		if err := json.Unmarshal([]byte(raw.String), &sm); err == nil {
			return sm, nil
		}
	}
	res, err := s.loadScan(id)
	if err != nil {
		return scan.Summary{}, err
	}
	return res.Summary, nil
}

// scanFor loads a scan for a principal: whole, or filtered to their scope
// (and not found when it holds nothing of theirs).
func (s *Server) scanFor(id string, p *api.Principal) (*scan.Result, error) {
	sc, err := s.ScoperFor(p)
	if err != nil {
		return nil, err
	}
	if sc == nil {
		return s.loadScan(id)
	}
	res, err := s.scopedScan(id, sc)
	if errors.Is(err, errOutOfScope) {
		return nil, sql.ErrNoRows
	}
	return res, err
}

// loadSummaries reads the summaries of many scans in a few queries.
func (s *Server) loadSummaries(ids []string) (map[string]scan.Summary, error) {
	out := make(map[string]scan.Summary, len(ids))
	for start := 0; start < len(ids); start += 500 {
		chunk := ids[start:min(start+500, len(ids))]
		args := make([]any, len(chunk))
		for i, id := range chunk {
			args[i] = id
		}
		rows, err := s.db.Query(`SELECT id, summary FROM scans WHERE id IN (?`+strings.Repeat(`,?`, len(chunk)-1)+`)`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id string
			var raw sql.NullString
			if err := rows.Scan(&id, &raw); err != nil {
				rows.Close()
				return nil, err
			}
			var sm scan.Summary
			if raw.Valid && raw.String != "" && json.Unmarshal([]byte(raw.String), &sm) == nil {
				out[id] = sm
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	for _, id := range ids {
		if _, ok := out[id]; !ok { // stored before the summary column existed
			sm, err := s.loadSummary(id)
			if err != nil {
				return nil, err
			}
			out[id] = sm
		}
	}
	return out, nil
}

func (s *Server) getScan(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	res, err := s.scanFor(r.PathValue("id"), p)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "no such scan")
		return
	} else if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, res)
}

func (s *Server) scanReport(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	res, err := s.scanFor(r.PathValue("id"), p)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "no such scan")
		return
	} else if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "html"
	}
	types := map[string]string{"html": "text/html; charset=utf-8", "json": "application/json", "sarif": "application/sarif+json", "csv": "text/csv", "cyclonedx": "application/vnd.cyclonedx+json", "cyclonedx-files": "application/vnd.cyclonedx+json"}
	ct, ok := types[format]
	if !ok {
		writeErr(w, 400, "format must be html, json, sarif, csv, cyclonedx or cyclonedx-files")
		return
	}
	w.Header().Set("Content-Type", ct)
	if format != "html" {
		ext := map[string]string{"cyclonedx": "cdx.json", "cyclonedx-files": "cdx.json"}[format]
		if ext == "" {
			ext = format
		}
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="rewrap-%s.%s"`, r.PathValue("id"), ext))
	}
	report.Write(w, format, res)
}

// latestScans returns the newest scan of every (agent, location).
// latestCond selects, in a query over scans s, the newest scan of each
// (agent, location).
const latestCond = `s.finished = (SELECT MAX(s2.finished) FROM scans s2 WHERE s2.agent_id = s.agent_id AND s2.location = s.location)`

// likeEscape makes s match literally in a LIKE pattern with ESCAPE '\'.
func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

func (s *Server) latestScans() ([]api.ScanSummary, []string, error) {
	rows, err := s.db.Query(`SELECT ` + scanCols + ` FROM scans s LEFT JOIN agents a ON a.id = s.agent_id
		WHERE ` + latestCond + `
		ORDER BY s.location`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var out []api.ScanSummary
	var ids []string
	for rows.Next() {
		x, err := scanSummary(rows)
		if err != nil {
			return nil, nil, err
		}
		out = append(out, x)
		ids = append(ids, x.ID)
	}
	return out, ids, rows.Err()
}

func (s *Server) overview(w http.ResponseWriter, _ *http.Request, p *api.Principal) {
	s.sweepIfDue()
	if sc, err := s.ScoperFor(p); err != nil {
		writeErr(w, 403, err.Error())
		return
	} else if sc != nil {
		s.scopedOverview(w, sc)
		return
	}
	ov, err := s.Overview()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, ov)
}

// Overview is the whole organization's overview (an MSP's summary of a
// tenant uses it too).
func (s *Server) Overview() (api.Overview, error) {
	var ov api.Overview
	latest, ids, err := s.latestScans()
	if err != nil {
		return ov, err
	}
	ov = api.Overview{Assessment: scan.AssessmentNone, ByRisk: map[string]int{}, ByFormat: map[string]int{}, ByMigrate: map[string]int{}, Latest: latest, Trend: []api.TrendPoint{}}
	if ov.Latest == nil {
		ov.Latest = []api.ScanSummary{}
	}
	var total scan.Summary
	total.ByRisk = ov.ByRisk
	assessments := map[string]int{}
	for _, x := range latest {
		assessments[x.Assessment]++
		ov.Errors += x.Errors
	}
	sums, err := s.loadSummaries(ids)
	if err != nil {
		return ov, err
	}
	for _, id := range ids {
		sm := sums[id]
		ov.Sources++
		ov.Objects += sm.Objects
		ov.Findings += sm.Findings
		ov.QuantumVulnerable += sm.QuantumVulnerable
		for k, v := range sm.ByRisk {
			ov.ByRisk[k] += v
		}
		total.AddTest(sm.TestCode)
		for k, v := range sm.ByFormat {
			ov.ByFormat[k] += v
		}
		for k, v := range sm.ByMigrate {
			ov.ByMigrate[k] += v
		}
		total.Objects += sm.Objects
	}
	// The overall score comes from the summed risk counts, never an average
	// of per-source scores (which clean sources would dilute).
	switch {
	case ov.Sources == 0 || assessments[scan.AssessmentNone] == ov.Sources:
		ov.Assessment, ov.Score = scan.AssessmentNone, 0
	case assessments[scan.AssessmentNone] > 0 || assessments[scan.AssessmentPartial] > 0:
		ov.Assessment, ov.Score = scan.AssessmentPartial, scan.Score(total)
	default:
		ov.Assessment, ov.Score = scan.AssessmentComplete, scan.Score(total)
	}
	if ov.Assessment != scan.AssessmentNone {
		ov.ScoreReason = scan.ScoreReason(total)
		if ov.Findings > 0 {
			ov.Progress = total.ByRisk["none"] * 100 / ov.Findings
		}
	}
	// The newest 1000 scans, oldest first.
	rows, err := s.db.Query(`SELECT finished, score, location FROM (SELECT finished, score, location FROM scans ORDER BY finished DESC LIMIT 1000) ORDER BY finished`)
	if err == nil {
		for rows.Next() {
			var t string
			var p api.TrendPoint
			rows.Scan(&t, &p.Score, &p.Location)
			p.Time, _ = time.Parse(time.RFC3339Nano, t)
			ov.Trend = append(ov.Trend, p)
		}
		rows.Close()
	}
	agents, _ := s.agents()
	ov.AgentsTotal = len(agents)
	for _, a := range agents {
		if a.Online {
			ov.AgentsOnline++
		}
	}
	s.db.QueryRow(`SELECT COUNT(*) FROM jobs WHERE status IN (?, ?)`, api.StatusQueued, api.StatusRunning).Scan(&ov.JobsActive)
	return ov, nil
}

func (s *Server) inventory(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	sc, err := s.ScoperFor(p)
	if err != nil {
		writeErr(w, 403, err.Error())
		return
	}
	q := r.URL.Query()
	minRisk := algo.RiskNone
	if v := q.Get("risk"); v != "" {
		rk, err := algo.ParseRisk(v)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		minRisk = rk
	}
	_, ids, err := s.latestScans()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if len(ids) == 0 {
		writeJSON(w, 200, []scan.Finding{})
		return
	}
	// "+f.scan_id" keeps SQLite from choosing the scan_id index: walking
	// findings_order lets it stop at the row limit instead of sorting
	// every finding of every source.
	// (The unary + is SQLite syntax; PostgreSQL plans this well without it.)
	hint := "+"
	if s.db.Postgres() {
		hint = ""
	}
	where := []string{hint + `f.scan_id IN (?` + strings.Repeat(`,?`, len(ids)-1) + `)`, `f.risk >= ?`}
	args := make([]any, 0, len(ids)+3)
	for _, id := range ids {
		args = append(args, id)
	}
	args = append(args, int(minRisk))
	if v := q.Get("format"); v != "" {
		where, args = append(where, `f.format = ?`), append(args, v)
	}
	if q.Get("quantum_vulnerable") == "true" {
		where = append(where, `f.qv = 1`)
	}
	if v := strings.ToLower(q.Get("q")); v != "" {
		// On PostgreSQL the trigram index is looked up with the term's most
		// selective word only: words found in nearly every finding ("host",
		// "file") cost the index time in step with the inventory. The whole
		// term is then checked on the rows found (the || '' keeps the index
		// out of that check), so results are the same.
		if tok := searchToken(v); s.db.Postgres() && tok != v {
			where = append(where, `f.search LIKE ? ESCAPE '\'`, `(f.search || '') LIKE ? ESCAPE '\'`)
			args = append(args, "%"+likeEscape(tok)+"%", "%"+likeEscape(v)+"%")
		} else {
			where, args = append(where, `f.search LIKE ? ESCAPE '\'`), append(args, "%"+likeEscape(v)+"%")
		}
	}
	limit := 5000
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			writeErr(w, 400, "limit must be a positive number")
			return
		}
		limit = min(n, 5000)
	}
	if sc != nil {
		s.scopedInventory(w, r, sc, where, args, limit)
		return
	}
	rows, err := s.db.Query(`SELECT f.data FROM findings f WHERE `+strings.Join(where, " AND ")+
		` ORDER BY f.risk DESC, f.location LIMIT `+strconv.Itoa(limit), args...)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	// The stored findings are written out as they are: decoding and
	// encoding thousands of them was half of a search's time.
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(200)
	bw := bufio.NewWriterSize(w, 64<<10)
	bw.WriteByte('[')
	first := true
	for rows.Next() {
		var raw []byte
		if rows.Scan(&raw) != nil || !json.Valid(raw) {
			continue
		}
		if !first {
			bw.WriteByte(',')
		}
		first = false
		bw.Write(raw)
	}
	bw.WriteString("]\n")
	bw.Flush()
}

// searchToken picks the part of a search term to look up in the trigram
// index: the longest word with a digit in it (an identifier, a port, a key
// size), else the longest word, if it has at least three characters (a
// trigram); else the whole term.
func searchToken(term string) string {
	words := strings.FieldsFunc(term, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	best, bestDigit := "", false
	for _, w := range words {
		digit := strings.ContainsFunc(w, unicode.IsDigit)
		switch {
		case len(w) < 3:
		case digit && !bestDigit, digit == bestDigit && len(w) > len(best):
			best, bestDigit = w, digit
		}
	}
	if best == "" {
		return term
	}
	return best
}

// ---------------------------------------------------------------- policies & audit

func (s *Server) getPolicies(w http.ResponseWriter, _ *http.Request, _ *api.Principal) {
	ps, err := s.Policies()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, ps)
}

func (s *Server) putPolicies(w http.ResponseWriter, r *http.Request, p *api.Principal) {
	var raw json.RawMessage
	if err := readJSON(r, &raw, 1<<20); err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	ps, err := policy.Parse(raw)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := s.setSetting("policies", string(raw)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.Audit(api.Actor(p), "policies.update", "", fmt.Sprintf("default=%s policies=%v", ps.Default, ps.Names()))
	writeJSON(w, 200, ps)
}

// listAudit returns audit entries newest first. limit (1 to 1000, default
// 1000) caps the page; before=SEQ returns only entries older than SEQ, so a
// client pages back through the chain without loading it whole.
func (s *Server) listAudit(w http.ResponseWriter, r *http.Request, _ *api.Principal) {
	q := r.URL.Query()
	limit := 1000
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			writeErr(w, 400, "limit must be a positive number")
			return
		}
		limit = min(n, 1000)
	}
	where, args := "", []any{}
	if v := q.Get("before"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 1 {
			writeErr(w, 400, "before must be an entry number (seq)")
			return
		}
		where, args = ` WHERE seq < ?`, append(args, n)
	}
	rows, err := s.db.Query(`SELECT seq, ts, actor, action, COALESCE(target,''), COALESCE(details,''), hash FROM audit`+where+` ORDER BY seq DESC LIMIT `+strconv.Itoa(limit), args...)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	out := []api.AuditEntry{}
	for rows.Next() {
		var e api.AuditEntry
		var ts string
		if err := rows.Scan(&e.Seq, &ts, &e.Actor, &e.Action, &e.Target, &e.Details, &e.Hash); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		e.Time, _ = time.Parse(time.RFC3339Nano, ts)
		out = append(out, e)
	}
	writeJSON(w, 200, out)
}

// findingsCount is "1 finding" or "N findings", for the audit log (TR-25).
func findingsCount(n int) string {
	if n == 1 {
		return "1 finding"
	}
	return fmt.Sprintf("%d findings", n)
}
