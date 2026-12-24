// SPDX-License-Identifier: FSL-1.1-ALv2

package plan

import (
	"encoding/csv"
	"fmt"
	"io"
	"iter"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

// The federal inventory: what US federal civilian agencies report each year
// about their cryptography that a cryptographically relevant quantum
// computer (CRQC) could break, under OMB M-23-02 (continued by M-26-15).
// One row per system, quantum-vulnerable algorithm and cryptographic
// function, prioritized: High Value Assets and high-impact systems first,
// then data that must stay protected longest. See docs/federal-inventory.md
// for the field mapping and which fields come from where.

// FederalRow is one line of the inventory.
type FederalRow struct {
	FISMAID     string   `json:"fisma_id"`
	System      string   `json:"system"`
	FIPS199     string   `json:"fips199"`
	HVA         string   `json:"hva"`
	Algorithm   string   `json:"algorithm"`
	KeyLength   string   `json:"key_length"`
	Function    string   `json:"function"`
	Formats     []string `json:"formats"`
	Instances   int      `json:"instances"`
	Examples    []string `json:"examples"`
	ProtectYrs  int      `json:"protect_years"`
	Hosting     string   `json:"hosting"`
	OS          string   `json:"os"`
	Vendor      string   `json:"vendor"`
	Owner       string   `json:"owner"`
	Team        string   `json:"team"`
	TargetDate  string   `json:"target_date"`
	Accepted    int      `json:"accepted_risk"` // instances under a documented exception
	Unassigned  bool     `json:"unassigned"`    // no system in the CMDB claims these
	SystemID    string   `json:"system_id"`
	priorityKey [4]int
}

// FederalSummary says how complete the inventory is.
type FederalSummary struct {
	Rows           int      `json:"rows"`
	Systems        int      `json:"systems"`
	Instances      int      `json:"instances"`
	MissingFISMA   []string `json:"missing_fisma_id,omitempty"`
	MissingFIPS199 []string `json:"missing_fips199,omitempty"`
	MissingHVA     []string `json:"missing_hva,omitempty"`
	Unassigned     int      `json:"unassigned_instances"` // in no system: name them in the CMDB
}

// FederalInventory builds the inventory from scan results and systems.
func FederalInventory(results []*scan.Result, systems []System, exceptions []Exception, vendors []Vendor) ([]FederalRow, FederalSummary) {
	return FederalInventorySeq(slices.Values(results), systems, exceptions, vendors)
}

// FederalInventorySeq is FederalInventory over results read one at a time.
func FederalInventorySeq(results iter.Seq[*scan.Result], systems []System, exceptions []Exception, vendors []Vendor) ([]FederalRow, FederalSummary) {
	type key struct{ sys, alg, fn string }
	rows := map[key]*FederalRow{}
	var sum FederalSummary
	sysByID := map[string]System{}
	for _, s := range systems {
		sysByID[s.ID] = s
	}
	for r := range results {
		for _, f := range r.Findings {
			sys := MatchOn(f.Location, r.Host, systems)
			sid, sname := "", ""
			if sys != nil {
				sid, sname = sys.ID, sys.Name
			} else {
				sid = "unowned:" + gapKey(f.Location, r.Host)
				sname = "(not in CMDB) " + strings.TrimPrefix(strings.TrimPrefix(gapKey(f.Location, r.Host), "host:"), "bucket:")
			}
			excepted := false
			for _, e := range exceptions {
				if ok, _ := matchesOn(e.Pattern, f.Location, r.Host); ok {
					excepted = true
					break
				}
			}
			for _, a := range f.Algorithms {
				if a.Kind == "" {
					// An imported scan (or CBOM) may name the algorithm only.
					a = algo.Classify(a.Name)
				}
				if !a.QuantumVulnerable {
					continue
				}
				fn := cryptoFunction(f.Format, a)
				k := key{sid, a.Name, fn}
				row := rows[k]
				if row == nil {
					row = &FederalRow{SystemID: sid, System: sname, Algorithm: a.Name, KeyLength: keyLength(a.Name), Function: fn, Unassigned: sys == nil}
					if sys != nil {
						row.FISMAID, row.FIPS199, row.HVA = sys.FISMAID, sys.FIPS199, sys.HVA
						row.ProtectYrs = sys.secrecy()
						row.Hosting, row.OS, row.Owner, row.Team, row.TargetDate = sys.Hosting, sys.OS, sys.Owner, sys.Team, sys.TargetDate
					}
					if row.ProtectYrs == 0 {
						row.ProtectYrs = r.Secrecy
					}
					if row.ProtectYrs == 0 {
						row.ProtectYrs = 10 // Rewrap's default horizon
					}
					rows[k] = row
				}
				row.Instances++
				if excepted {
					row.Accepted++
				}
				if !contains(row.Formats, f.Format) {
					row.Formats = append(row.Formats, f.Format)
				}
				if len(row.Examples) < 3 && !contains(row.Examples, f.Location) {
					row.Examples = append(row.Examples, f.Location)
				}
				if v := matchVendor(f, vendors); v != nil && !strings.Contains(row.Vendor, v.Name) {
					row.Vendor = strings.TrimPrefix(row.Vendor+"; "+v.Name, "; ")
				}
			}
		}
	}
	out := make([]FederalRow, 0, len(rows))
	systemsSeen := map[string]bool{}
	missing := func(list *[]string, name string) {
		if !contains(*list, name) {
			*list = append(*list, name)
		}
	}
	for _, r := range rows {
		hva := 0
		if r.HVA == "yes" {
			hva = 1
		}
		r.priorityKey = [4]int{hva, fipsRank[r.FIPS199], r.ProtectYrs, r.Instances}
		sort.Strings(r.Formats)
		out = append(out, *r)
		sum.Instances += r.Instances
		if r.Unassigned {
			sum.Unassigned += r.Instances
			continue
		}
		systemsSeen[r.SystemID] = true
		if r.FISMAID == "" {
			missing(&sum.MissingFISMA, r.System)
		}
		if r.FIPS199 == "" {
			missing(&sum.MissingFIPS199, r.System)
		}
		if r.HVA == "" {
			missing(&sum.MissingHVA, r.System)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Unassigned != out[j].Unassigned {
			return !out[i].Unassigned // places in no system come last
		}
		a, b := out[i].priorityKey, out[j].priorityKey
		for k := range a {
			if a[k] != b[k] {
				return a[k] > b[k]
			}
		}
		if out[i].System != out[j].System {
			return out[i].System < out[j].System
		}
		return out[i].Algorithm+out[i].Function < out[j].Algorithm+out[j].Function
	})
	sort.Strings(sum.MissingFISMA)
	sort.Strings(sum.MissingFIPS199)
	sort.Strings(sum.MissingHVA)
	sum.Rows, sum.Systems = len(out), len(systemsSeen)
	return out, sum
}

var keyLenRe = regexp.MustCompile(`(\d{3,5})`)

// keyLength reads a key or curve size from an algorithm name (RSA-2048,
// ECDH-P256, P-384, X25519), or "" when the name has none.
func keyLength(name string) string {
	n := strings.ToUpper(name)
	switch {
	case strings.Contains(n, "25519"):
		return "255"
	case strings.Contains(n, "448"):
		return "448"
	}
	if m := keyLenRe.FindString(n); m != "" {
		return m
	}
	return ""
}

// cryptoFunction names the service an algorithm provides where it was
// found, in the terms the inventory uses.
func cryptoFunction(format string, a algo.Info) string {
	n := strings.ToUpper(a.Name)
	switch a.Kind {
	case algo.Signature:
		return "Digital signature"
	case algo.Protocol:
		return "Secure transport (key establishment and authentication)"
	case algo.Asymmetric:
		switch format {
		case scan.FormatCertificate, scan.FormatPrivateKey, scan.FormatPublicKey, scan.FormatSSHKey, scan.FormatOpenPGPKey, scan.FormatJKS:
			if strings.HasPrefix(n, "RSA") {
				return "Key establishment and digital signature"
			}
			if strings.HasPrefix(n, "EC") || strings.HasPrefix(n, "P-") {
				return "Key establishment and digital signature"
			}
		}
		return "Key establishment"
	}
	return "Other"
}

// FederalCSVHeader names the columns, in order.
var FederalCSVHeader = []string{
	"Priority", "Agency system ID (FISMA)", "System name", "FIPS 199 impact", "High Value Asset",
	"Cryptographic algorithm", "Key length (bits)", "Cryptographic function", "Protocol or format",
	"Instances", "Example locations", "Data must stay protected (years)",
	"Hosting environment", "Operating system", "Vendor or product", "System owner", "Support team",
	"Migration target date", "Instances under accepted risk", "Notes",
}

// WriteFederalCSV writes the inventory as CSV, one row per FederalRow.
func WriteFederalCSV(w io.Writer, rows []FederalRow) error {
	cw := csv.NewWriter(w)
	cw.Write(FederalCSVHeader)
	for i, r := range rows {
		note := ""
		if r.Unassigned {
			note = "No system in the CMDB claims these; assign them before submitting."
		}
		cw.Write(safeRow([]string{
			strconv.Itoa(i + 1), cell(r.FISMAID), cell(r.System), r.FIPS199, r.HVA,
			cell(r.Algorithm), r.KeyLength, r.Function, cell(strings.Join(r.Formats, "; ")),
			strconv.Itoa(r.Instances), cell(strings.Join(r.Examples, "; ")), strconv.Itoa(r.ProtectYrs),
			cell(r.Hosting), cell(r.OS), cell(r.Vendor), cell(r.Owner), cell(r.Team),
			r.TargetDate, strconv.Itoa(r.Accepted), note,
		}))
	}
	cw.Flush()
	return cw.Error()
}

// cell keeps a spreadsheet from reading a value as a formula.
func cell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// String describes what is missing, for people preparing the submission.
func (s FederalSummary) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d rows: %d instances of quantum-vulnerable cryptography in %d systems.\n", s.Rows, s.Instances, s.Systems)
	list := func(what string, names []string) {
		if len(names) == 0 {
			return
		}
		shown, more := names, ""
		if len(names) > 5 {
			shown, more = names[:5], fmt.Sprintf(" and %d more", len(names)-5)
		}
		fmt.Fprintf(&b, "Missing %s for %d system(s): %s%s.\n", what, len(names), strings.Join(shown, ", "), more)
	}
	list("a FISMA system ID", s.MissingFISMA)
	list("a FIPS 199 impact level", s.MissingFIPS199)
	list("the High Value Asset flag", s.MissingHVA)
	if s.Unassigned > 0 {
		fmt.Fprintf(&b, "%d instance(s) are in no system: add those places to the CMDB.\n", s.Unassigned)
	}
	return b.String()
}
