// SPDX-License-Identifier: FSL-1.1-ALv2

package plan

import (
	"encoding/csv"
	"fmt"
	"io"
	"iter"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/netscan"
	"github.com/miteshpant/rewrap/pkg/scan"
)

// The federal migration plan: OMB M-26-15 (June 2026, implementing
// Executive Order 14412) asks agencies for a dated plan built on the
// M-23-02 inventory. One row per system: whether it can be fixed in place
// or must be replaced (systems that cannot support post-quantum or hybrid
// cryptography are flagged for replacement), the deadlines that apply to
// it, where its own target date falls among the memo's phases, and whether
// its TLS services support TLS 1.3, which the memo requires by
// 2 January 2030. The dates are as public summaries of the memo report
// them; docs/federal-inventory.md says how to check them against the text.

// Deadlines from the memo as publicly summarized.
const (
	// High Value Assets and high-impact (FIPS 199 high) systems.
	DeadlineKeyEstablishment = "2030-12-31"
	DeadlineSignatures       = "2031-12-31"
	// Every other system.
	DeadlineOther = "2035-12-31"
	// TLS 1.3 or a successor.
	DeadlineTLS13 = "2030-01-02"
)

// MemoPhase names the phase of the memo a date falls in.
func MemoPhase(date string) string {
	if len(date) < 4 {
		return ""
	}
	y, err := strconv.Atoi(date[:4])
	if err != nil {
		return ""
	}
	switch {
	case y <= 2027:
		return "1 Discovery and inventory (2026-27)"
	case y == 2028:
		return "2 Pilots (2028)"
	case y <= 2030:
		return "3 Key establishment, highest-risk systems (by 2030)"
	case y == 2031:
		return "4 Signatures, highest-risk systems (by 2031)"
	case y <= 2035:
		return "5 Remaining systems (by 2035)"
	}
	return "After 2035"
}

// Plan dispositions.
const (
	DispositionFix     = "Fix"
	DispositionReplace = "Replace"
	DispositionReview  = "Review"
)

// MigrationRow is one system of the plan.
type MigrationRow struct {
	FISMAID     string   `json:"fisma_id"`
	System      string   `json:"system"`
	SystemID    string   `json:"system_id"`
	FIPS199     string   `json:"fips199"`
	HVA         string   `json:"hva"`
	Instances   int      `json:"instances"` // quantum-vulnerable algorithms found
	KeyEst      int      `json:"key_establishment"`
	Signatures  int      `json:"signatures"`
	Disposition string   `json:"disposition"` // Fix, Replace, Review
	Why         string   `json:"why"`
	RequiredKE  string   `json:"required_key_establishment"`
	RequiredSig string   `json:"required_signatures"`
	TargetDate  string   `json:"target_date"`
	TargetPhase string   `json:"target_phase"`
	Schedule    string   `json:"schedule"` // on schedule, late, no target date
	TLSServices int      `json:"tls_services"`
	TLS13       int      `json:"tls13_services"`
	TLSVerdict  string   `json:"tls13"` // meets, does not meet, no TLS services scanned
	TLSLacking  []string `json:"tls_lacking,omitempty"`
	Owner       string   `json:"owner"`
	Team        string   `json:"team"`
	Vendors     []string `json:"vendors,omitempty"`
	highRisk    bool
}

// MigrationSummary counts what the plan asks of people.
type MigrationSummary struct {
	Systems  int      `json:"systems"`
	Fix      int      `json:"fix"`
	Replace  []string `json:"replace,omitempty"`
	Review   []string `json:"review,omitempty"`
	Late     []string `json:"late,omitempty"`
	NoTarget []string `json:"no_target,omitempty"`
	TLSFail  []string `json:"tls13_missing,omitempty"`
}

// FederalMigrationPlan builds the plan from scan results and systems. now
// is used for nothing but stability in tests; dates come from the memo.
func FederalMigrationPlan(results []*scan.Result, systems []System, vendors []Vendor, now time.Time) ([]MigrationRow, MigrationSummary) {
	return FederalMigrationPlanSeq(slices.Values(results), systems, vendors, now)
}

// FederalMigrationPlanSeq is FederalMigrationPlan over results read one at
// a time.
func FederalMigrationPlanSeq(results iter.Seq[*scan.Result], systems []System, vendors []Vendor, _ time.Time) ([]MigrationRow, MigrationSummary) {
	rows := map[string]*MigrationRow{}
	sysByID := map[string]*System{}
	for i := range systems {
		sysByID[systems[i].ID] = &systems[i]
	}
	var sum MigrationSummary
	automatic := map[string]bool{} // systems with findings Rewrap migrates in place
	config := map[string]bool{}    // with TLS 1.3 services: hybrid key exchange is a configuration change
	manual := map[string]bool{}
	noPlanVendors := map[string][]string{}
	for r := range results {
		for _, f := range r.Findings {
			sys := MatchOn(f.Location, r.Host, systems)
			if sys == nil {
				continue // the inventory lists these; a plan needs an owner
			}
			row := rows[sys.ID]
			if row == nil {
				row = &MigrationRow{SystemID: sys.ID, System: sys.Name, FISMAID: sys.FISMAID, FIPS199: sys.FIPS199, HVA: sys.HVA,
					TargetDate: sys.TargetDate, Owner: sys.Owner, Team: sys.Team, highRisk: sys.HVA == "yes" || sys.FIPS199 == "high"}
				rows[sys.ID] = row
			}
			if f.Format == netscan.FormatTLS {
				row.TLSServices++
				if f.Labels["version"] == "TLS 1.3" {
					row.TLS13++
				} else if len(row.TLSLacking) < 5 {
					row.TLSLacking = append(row.TLSLacking, f.Location)
				}
			}
			vuln := false
			for _, a := range f.Algorithms {
				if a.Kind == "" {
					a = algo.Classify(a.Name)
				}
				if !a.QuantumVulnerable {
					continue
				}
				vuln = true
				row.Instances++
				if a.Kind == algo.Signature {
					row.Signatures++
				} else {
					row.KeyEst++
				}
			}
			if !vuln && !f.QuantumVulnerable {
				continue
			}
			switch {
			case f.Migrate == scan.MigrateRewrap || f.Migrate == scan.MigrateWithKey:
				automatic[sys.ID] = true
			case f.Format == netscan.FormatTLS && f.Labels["version"] == "TLS 1.3":
				config[sys.ID] = true
			default:
				manual[sys.ID] = true
			}
			if v := matchVendor(f, vendors); v != nil {
				if !contains(row.Vendors, v.Name) {
					row.Vendors = append(row.Vendors, v.Name)
				}
				if v.Status == "no-plan" && !contains(noPlanVendors[sys.ID], v.Name) {
					noPlanVendors[sys.ID] = append(noPlanVendors[sys.ID], v.Name)
				}
			}
		}
	}
	out := make([]MigrationRow, 0, len(rows))
	for id, row := range rows {
		if row.Instances == 0 && row.TLSServices == 0 {
			continue // nothing quantum-vulnerable and no TLS service: no plan row
		}
		sys := sysByID[id]
		if row.highRisk {
			row.RequiredKE, row.RequiredSig = DeadlineKeyEstablishment, DeadlineSignatures
		} else {
			row.RequiredKE, row.RequiredSig = DeadlineOther, DeadlineOther
		}
		switch {
		case sys.PQCSupport == "no":
			row.Disposition, row.Why = DispositionReplace, "the CMDB says it cannot support post-quantum or hybrid cryptography"
		case len(noPlanVendors[id]) > 0:
			row.Disposition, row.Why = DispositionReplace, "vendor with no post-quantum plan: "+strings.Join(noPlanVendors[id], ", ")+" (replace, or obtain a dated plan)"
		case row.Instances == 0:
			row.Disposition, row.Why = DispositionFix, "no quantum-vulnerable cryptography found; only the TLS check applies"
		case sys.PQCSupport == "yes":
			row.Disposition, row.Why = DispositionFix, "the CMDB says it supports post-quantum or hybrid cryptography"
		case !manual[id] && (automatic[id] || config[id]):
			var how []string
			if automatic[id] {
				how = append(how, "files Rewrap upgrades in place")
			}
			if config[id] {
				how = append(how, "TLS 1.3 services, where hybrid post-quantum key exchange is a configuration change")
			}
			row.Disposition, row.Why = DispositionFix, "every finding is in "+strings.Join(how, " or ")
		default:
			row.Disposition, row.Why = DispositionReview, "no evidence yet whether it can support post-quantum cryptography: record pqc_support in the CMDB"
		}
		required := ""
		if row.KeyEst > 0 {
			required = row.RequiredKE
		}
		if row.Signatures > 0 && (required == "" || row.RequiredSig < required) {
			required = row.RequiredSig
		}
		if required == "" {
			required = DeadlineTLS13
		}
		switch {
		case row.TargetDate == "":
			row.Schedule = "no target date"
		case row.TargetDate <= required:
			row.Schedule = "on schedule"
		default:
			row.Schedule = "late (required by " + required + ")"
		}
		row.TargetPhase = MemoPhase(row.TargetDate)
		switch {
		case row.TLSServices == 0:
			row.TLSVerdict = "no TLS services scanned"
		case row.TLS13 == row.TLSServices:
			row.TLSVerdict = "meets"
		default:
			row.TLSVerdict = "does not meet"
		}
		sort.Strings(row.Vendors)
		out = append(out, *row)
	}
	// Highest risk first, then what needs a person (replace, review), then
	// the earliest deadline.
	rank := map[string]int{DispositionReplace: 0, DispositionReview: 1, DispositionFix: 2}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.highRisk != b.highRisk {
			return a.highRisk
		}
		if rank[a.Disposition] != rank[b.Disposition] {
			return rank[a.Disposition] < rank[b.Disposition]
		}
		if a.Instances != b.Instances {
			return a.Instances > b.Instances
		}
		return a.System < b.System
	})
	for _, r := range out {
		sum.Systems++
		switch r.Disposition {
		case DispositionFix:
			sum.Fix++
		case DispositionReplace:
			sum.Replace = append(sum.Replace, r.System)
		case DispositionReview:
			sum.Review = append(sum.Review, r.System)
		}
		if strings.HasPrefix(r.Schedule, "late") {
			sum.Late = append(sum.Late, r.System)
		}
		if r.TargetDate == "" {
			sum.NoTarget = append(sum.NoTarget, r.System)
		}
		if r.TLSVerdict == "does not meet" {
			sum.TLSFail = append(sum.TLSFail, r.System)
		}
	}
	return out, sum
}

// MigrationCSVHeader names the plan's columns, in order.
var MigrationCSVHeader = []string{
	"Priority", "Agency system ID (FISMA)", "System name", "FIPS 199 impact", "High Value Asset",
	"Quantum-vulnerable instances", "Key establishment instances", "Signature instances",
	"Fix or replace", "Why", "Key establishment required by", "Signatures required by",
	"Migration target date", "Target date phase", "Schedule",
	"TLS services scanned", "TLS services with TLS 1.3", "TLS 1.3 requirement (by 2030-01-02)", "TLS services without TLS 1.3 (examples)",
	"Vendors or products", "System owner", "Support team",
}

// WriteMigrationCSV writes the plan as CSV.
func WriteMigrationCSV(w io.Writer, rows []MigrationRow) error {
	cw := csv.NewWriter(w)
	cw.Write(MigrationCSVHeader)
	for i, r := range rows {
		cw.Write(safeRow([]string{
			strconv.Itoa(i + 1), cell(r.FISMAID), cell(r.System), r.FIPS199, r.HVA,
			strconv.Itoa(r.Instances), strconv.Itoa(r.KeyEst), strconv.Itoa(r.Signatures),
			r.Disposition, cell(r.Why), r.RequiredKE, r.RequiredSig,
			r.TargetDate, r.TargetPhase, r.Schedule,
			strconv.Itoa(r.TLSServices), strconv.Itoa(r.TLS13), r.TLSVerdict, cell(strings.Join(r.TLSLacking, "; ")),
			cell(strings.Join(r.Vendors, "; ")), cell(r.Owner), cell(r.Team),
		}))
	}
	cw.Flush()
	return cw.Error()
}

// String describes what the plan still needs from people.
func (s MigrationSummary) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d systems: %d to fix in place, %d to replace, %d to review.\n", s.Systems, s.Fix, len(s.Replace), len(s.Review))
	list := func(what string, names []string) {
		if len(names) == 0 {
			return
		}
		shown, more := names, ""
		if len(names) > 5 {
			shown, more = names[:5], fmt.Sprintf(" and %d more", len(names)-5)
		}
		fmt.Fprintf(&b, "%s (%d): %s%s.\n", what, len(names), strings.Join(shown, ", "), more)
	}
	list("Replace", s.Replace)
	list("Review whether they can support post-quantum cryptography", s.Review)
	list("Target date later than the deadline", s.Late)
	list("No target date", s.NoTarget)
	list("TLS services without TLS 1.3", s.TLSFail)
	return b.String()
}
