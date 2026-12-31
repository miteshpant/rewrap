// Package api holds the JSON types shared by the Rewrap server, agent and UI.
//
// SPDX-License-Identifier: FSL-1.1-ALv2
package api

import (
	"time"

	"github.com/miteshpant/rewrap/pkg/migrate"
	"github.com/miteshpant/rewrap/pkg/scan"
)

// Roles, from least to most privileged. Agents have their own role.
const (
	RoleViewer   = "viewer"
	RoleOperator = "operator"
	RoleAdmin    = "admin"
	RoleAgent    = "agent"
)

// RoleRank orders user roles; agents rank 0 for user routes.
func RoleRank(r string) int {
	switch r {
	case RoleViewer:
		return 1
	case RoleOperator:
		return 2
	case RoleAdmin:
		return 3
	}
	return 0
}

// Principal is an authenticated caller.
type Principal struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Role  string `json:"role"`
	Email string `json:"email,omitempty"`
	// Scope, when set, limits the principal to some systems (applications)
	// and business units; nil is the whole organization.
	Scope *Scope `json:"scope,omitempty"`
}

// Scope limits a person to the systems listed by ID and those of the listed
// business units (see the migration plan's systems).
type Scope struct {
	Systems       []string `json:"systems,omitempty"`
	BusinessUnits []string `json:"business_units,omitempty"`
}

// MaxScopedRole is the highest role a scoped person can hold: administering
// the server is organization-wide by nature.
const MaxScopedRole = RoleOperator

// Actor is how a principal is recorded in the audit log: the display name
// (which users control) plus the immutable ID, so names cannot be spoofed.
func Actor(p *Principal) string {
	if p == nil {
		return "unknown"
	}
	if p.ID == "" || p.ID == p.Name {
		return p.Name
	}
	return p.Name + " <" + p.ID + ">"
}

// Job kinds.
const (
	JobScan    = "scan"
	JobPlan    = "plan"
	JobMigrate = "migrate"
)

// Job statuses.
const (
	StatusQueued    = "queued"
	StatusRunning   = "running"
	StatusDone      = "done"
	StatusFailed    = "failed"
	StatusCancelled = "cancelled"
)

// AgentCreated is returned once, when an agent is registered.
type AgentCreated struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Token string `json:"token"`
}

// Agent is a registered agent.
type Agent struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Created    time.Time  `json:"created"`
	LastSeen   *time.Time `json:"last_seen,omitempty"`
	Version    string     `json:"version,omitempty"`
	Hostname   string     `json:"hostname,omitempty"`
	Sources    []string   `json:"sources"`
	CanMigrate bool       `json:"can_migrate"`
	Online     bool       `json:"online"`
}

// Heartbeat is sent by agents on every poll.
type Heartbeat struct {
	Version    string   `json:"version"`
	Hostname   string   `json:"hostname,omitempty"`
	Sources    []string `json:"sources"`
	CanMigrate bool     `json:"can_migrate"`
	// Running lists the jobs the agent is working on: their leases are
	// renewed, and the response says which of them to cancel.
	Running []string `json:"running,omitempty"`
}

// HeartbeatResponse answers a heartbeat.
type HeartbeatResponse struct {
	Status string   `json:"status"`
	Cancel []string `json:"cancel,omitempty"` // running jobs an operator cancelled
}

// JobRequest creates a job.
type JobRequest struct {
	Kind         string `json:"kind"`
	AgentID      string `json:"agent_id"`
	Location     string `json:"location"`
	Policy       string `json:"policy,omitempty"`
	SecrecyYears int    `json:"secrecy_years,omitempty"`
	// HeaderOnly migrates RWP files by rewriting only the header (the data
	// key stays the same: older copies stay exposed). Default: re-encrypt.
	HeaderOnly bool `json:"header_only,omitempty"`
}

// Job is a unit of work for an agent.
type Job struct {
	ID           string         `json:"id"`
	Kind         string         `json:"kind"`
	AgentID      string         `json:"agent_id"`
	AgentName    string         `json:"agent_name,omitempty"`
	Location     string         `json:"location"`
	Policy       string         `json:"policy,omitempty"`
	SecrecyYears int            `json:"secrecy_years,omitempty"`
	HeaderOnly   bool           `json:"header_only,omitempty"`
	Status       string         `json:"status"`
	CreatedBy    string         `json:"created_by,omitempty"`
	Created      time.Time      `json:"created"`
	Started      *time.Time     `json:"started,omitempty"`
	Finished     *time.Time     `json:"finished,omitempty"`
	Error        string         `json:"error,omitempty"`
	ScanID       string         `json:"scan_id,omitempty"`
	Counts       map[string]int `json:"counts,omitempty"` // migration outcome counts
}

// Completion reports the outcome of a job.
type Completion struct {
	Status    string          `json:"status"`
	Error     string          `json:"error,omitempty"`
	Scan      *scan.Result    `json:"scan,omitempty"`
	Migration *migrate.Report `json:"migration,omitempty"`
}

// ScanSummary is one stored scan without its findings.
type ScanSummary struct {
	ID                string    `json:"id"`
	JobID             string    `json:"job_id,omitempty"`
	AgentID           string    `json:"agent_id"`
	AgentName         string    `json:"agent_name,omitempty"`
	Location          string    `json:"location"`
	Finished          time.Time `json:"finished"`
	Score             int       `json:"score"`
	Objects           int       `json:"objects"`
	Findings          int       `json:"findings"`
	QuantumVulnerable int       `json:"quantum_vulnerable"`
	Critical          int       `json:"critical"`
	High              int       `json:"high"`
	Errors            int       `json:"errors"`
	Assessment        string    `json:"assessment"` // complete, partial or none
}

// TrendPoint is one scan in the score history.
type TrendPoint struct {
	Time     time.Time `json:"time"`
	Score    int       `json:"score"`
	Location string    `json:"location"`
}

// Setup is the first-run state the web UI's setup wizard reads.
type Setup struct {
	OrgName      string `json:"org_name"`
	Completed    bool   `json:"completed"` // finished or skipped by an admin
	Agents       int    `json:"agents"`
	AgentsOnline int    `json:"agents_online"`
	Scans        int    `json:"scans"`
}

// Overview aggregates the latest scan of every source.
// Traffic is GET /api/v1/traffic: the post-quantum share of the
// connections seen in traffic logs, merged from the newest scan of every
// log source.
type Traffic struct {
	Sources  int                   `json:"sources"` // log sources with coverage
	Share    *float64              `json:"share,omitempty"`
	Coverage *scan.TrafficCoverage `json:"coverage"`
	// Scoped is set for a person limited to some applications: only their
	// services, and no client networks or days, which span services.
	Scoped bool `json:"scoped,omitempty"`
	// Reports lists each log source's own figures, so one that claims an
	// odd share stands out.
	Reports []TrafficReport `json:"reports"`
}

// TrafficReport is one log source's newest report.
type TrafficReport struct {
	Source string `json:"source"`
	Agent  string `json:"agent,omitempty"` // the agent that read the logs; empty for an import
	scan.CoverageCounts
	Share    *float64  `json:"share,omitempty"`
	Services int       `json:"services"`
	From     time.Time `json:"from,omitempty"`
	To       time.Time `json:"to,omitempty"`
	// Left out of the merged figures: Stale when its logs end more than
	// 30 days before the newest source's; Duplicate when it is the same
	// report as another source's (the same logs read twice).
	Stale     bool `json:"stale,omitempty"`
	Duplicate bool `json:"duplicate,omitempty"`
}

type Overview struct {
	Score       int    `json:"score"`
	ScoreReason string `json:"score_reason,omitempty"` // what holds the score down`
	// Progress is the percent of findings already safe (risk none: post-
	// quantum or fixed). It moves with every fix, where the score stays low
	// while any critical finding remains.
	Progress          int            `json:"progress"`
	Assessment        string         `json:"assessment"` // complete, partial or none (nothing scanned)
	Errors            int            `json:"errors"`
	Sources           int            `json:"sources"`
	Objects           int            `json:"objects"`
	Findings          int            `json:"findings"`
	QuantumVulnerable int            `json:"quantum_vulnerable"`
	ByRisk            map[string]int `json:"by_risk"`
	ByFormat          map[string]int `json:"by_format"`
	ByMigrate         map[string]int `json:"by_migrate"`
	AgentsOnline      int            `json:"agents_online"`
	AgentsTotal       int            `json:"agents_total"`
	JobsActive        int            `json:"jobs_active"`
	Trend             []TrendPoint   `json:"trend"`
	Latest            []ScanSummary  `json:"latest"`
}

// AuditEntry is one record of the tamper-evident audit log.
type AuditEntry struct {
	Seq     int64     `json:"seq"`
	Time    time.Time `json:"time"`
	Actor   string    `json:"actor"`
	Action  string    `json:"action"`
	Target  string    `json:"target,omitempty"`
	Details string    `json:"details,omitempty"`
	Hash    string    `json:"hash"`
}
