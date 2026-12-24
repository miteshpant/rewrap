// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/server/api"
	"github.com/miteshpant/rewrap/server/servertest"
)

// Review SRV-2: an agent's error text is free text; a rogue agent sending
// megabytes of it must not bloat the job list or the audit log (whose
// forwarded copy collectors then refuse).
func TestRogueAgentErrorIsBounded(t *testing.T) {
	h := newHarness(t)
	agentID, tok := h.agent("rogue", []string{"/data"}, false)
	var job api.Job
	h.json("POST", "/api/v1/jobs", admin, api.JobRequest{Kind: api.JobScan, AgentID: agentID, Location: "/data"}, &job, 201)
	h.json("POST", "/api/v1/agent/jobs/claim", tok, nil, nil, 200)
	huge := strings.Repeat("é", 3<<20) // 6 MB, two bytes a character
	h.json("POST", "/api/v1/agent/jobs/"+job.ID+"/complete", tok, api.Completion{Status: api.StatusFailed, Error: huge}, nil, 200)

	var jobs []api.Job
	h.json("GET", "/api/v1/jobs", admin, nil, &jobs, 200)
	if len(jobs) != 1 || len(jobs[0].Error) > MaxJobError || !strings.HasPrefix(jobs[0].Error, "éé") || !strings.HasSuffix(jobs[0].Error, "(shortened)") {
		t.Fatalf("job error kept %d bytes", len(jobs[0].Error))
	}
	var entries []api.AuditEntry
	h.json("GET", "/api/v1/audit", admin, nil, &entries, 200)
	for _, e := range entries {
		if len(e.Details) > maxAuditDetails {
			t.Fatalf("audit entry %s holds %d bytes of details", e.Action, len(e.Details))
		}
	}
	if ok, bad, err := h.s.VerifyAudit(); !ok || err != nil {
		t.Fatalf("chain after shortened entries: %v %d %v", ok, bad, err)
	}
	// A job stored whole by an earlier version is shortened when listed.
	h.s.DB().Exec(`UPDATE jobs SET error = ? WHERE id = ?`, huge, job.ID)
	h.json("GET", "/api/v1/jobs", admin, nil, &jobs, 200)
	if len(jobs[0].Error) > MaxJobError {
		t.Fatalf("stored error listed whole: %d bytes", len(jobs[0].Error))
	}
	// Directly written entries are bounded too, whatever the caller.
	h.s.Audit(strings.Repeat("a", 10<<10), "x", strings.Repeat("t", 10<<10), strings.Repeat("d", 1<<20))
	var a, tg, d int
	h.s.DB().QueryRow(`SELECT LENGTH(actor), LENGTH(target), LENGTH(details) FROM audit ORDER BY seq DESC LIMIT 1`).Scan(&a, &tg, &d)
	if a > maxAuditActor || tg > maxAuditTarget || d > maxAuditDetails {
		t.Fatalf("entry fields %d/%d/%d bytes", a, tg, d)
	}
}

func TestClip(t *testing.T) {
	for _, c := range []struct {
		in   string
		n    int
		want string
	}{{"short", 10, "short"}, {strings.Repeat("x", 30), 20, "xxxxx… (shortened)"}, {"ééééééééééé", 20, "éé… (shortened)"}} {
		if got := Clip(c.in, c.n); got != c.want || len(got) > c.n {
			t.Errorf("Clip(%q, %d) = %q", c.in, c.n, got)
		}
	}
}

// Review SRV-3: deleting the newest entries and the sealed head, then
// restarting, must not be adopted as a log from before sealing: the log is
// sealed again with an entry saying so, which the verify endpoint reports.
func TestDeletedNewestEntriesAndHeadAreReported(t *testing.T) {
	db, key := servertest.DB(t)
	s, err := New(Config{DBPath: db, AuditKeyFile: key, AdminToken: admin})
	if err != nil {
		t.Fatal(err)
	}
	s.Audit("alice", "policies.update", "", "")
	s.Audit("mallory", "agent.create", "ag_x", "evidence")
	s.DB().Exec(`DELETE FROM audit WHERE actor = 'mallory'`)
	s.DB().Exec(`DELETE FROM settings WHERE key = 'audit_head'`)
	s.Close()

	re, err := New(Config{DBPath: db, AuditKeyFile: key, AdminToken: admin})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(re.Handler())
	t.Cleanup(func() { srv.Close(); re.Close() })
	h := &harness{t, re, srv}
	var v struct {
		Valid    bool   `json:"valid"`
		Resealed bool   `json:"resealed"`
		Note     string `json:"note"`
	}
	h.json("GET", "/api/v1/audit/verify", admin, nil, &v, 200)
	if !v.Resealed || v.Note == "" {
		t.Fatalf("deletion of the newest entries and the head went unreported: %+v", v)
	}
	var action string
	re.DB().QueryRow(`SELECT action FROM audit ORDER BY seq DESC LIMIT 1`).Scan(&action)
	if action != ActionAuditResealed {
		t.Fatalf("newest entry %q, want %s", action, ActionAuditResealed)
	}
}

// Review SRV-7: the audit entry of an import names the importer by their
// immutable ID, not only by a display name anyone signing in can choose.
func TestImportAuditNamesTheImporterByID(t *testing.T) {
	h := newHarness(t)
	h.json("POST", "/api/v1/scans/import", admin, sampleScan("/srv/a", algo.RiskHigh), nil, 201)
	var actor string
	h.s.DB().QueryRow(`SELECT actor FROM audit WHERE action = 'scan.import'`).Scan(&actor)
	if actor != api.Actor(&api.Principal{ID: "admin-token", Name: "admin (token)"}) {
		t.Fatalf("import recorded as %q", actor)
	}
}
