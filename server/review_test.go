// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"strings"
	"testing"

	"github.com/miteshpant/rewrap/server/api"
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
