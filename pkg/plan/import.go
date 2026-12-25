// SPDX-License-Identifier: FSL-1.1-ALv2

package plan

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Importing owners: a CSV (one row per asset, as most CMDB and spreadsheet
// exports are) or a ServiceNow JSON export becomes systems, one per
// application, each with its owner, team and the hosts, buckets and paths
// it is made of. Column names are matched loosely, so exports work as they
// come; ImportOptions can name columns explicitly.

// ImportOptions name the columns to use when the defaults don't fit.
type ImportOptions struct {
	AppColumn    string   // application or service name
	OwnerColumn  string   // person accountable
	TeamColumn   string   // support group
	AssetColumns []string // hosts, IPs, buckets, paths or URLs
	Source       string   // recorded on each system, e.g. "import: cmdb.csv"
}

// Imported is the result of an import.
type Imported struct {
	Systems  []System          `json:"systems"`
	Rows     int               `json:"rows"`
	Assets   int               `json:"assets"`
	Skipped  int               `json:"skipped"` // rows without an application or any asset
	Retired  int               `json:"retired"` // rows of retired or decommissioned assets, left out
	Warnings []string          `json:"warnings,omitempty"`
	Columns  map[string]string `json:"columns"` // role → column used
	// RowAssets lists, for each imported row, the patterns of the one
	// asset it describes (a host's name, FQDN and IP address together), so
	// assets can be counted as machines, not as identifiers.
	RowAssets [][]string `json:"-"`
}

// Column roles and the names exports commonly use for them (lower case,
// spaces and dots as underscores). The first match wins.
var columnAliases = map[string][]string{
	"app":            {"application", "app", "application_name", "app_name", "system", "business_service", "service", "application_service", "u_application", "business_application", "service_offering"},
	"owner":          {"owner", "owned_by", "application_owner", "business_owner", "technical_owner", "it_owner", "managed_by", "assigned_to", "contact", "owner_email"},
	"team":           {"team", "support_group", "assignment_group", "group", "managed_by_group"},
	"business_unit":  {"business_unit", "businessunit", "bu", "u_business_unit", "division", "department"},
	"classification": {"classification", "data_classification", "u_data_classification", "sensitivity", "data_sensitivity"},
	"exposure":       {"exposure", "u_exposure", "environment_exposure", "network_exposure", "internet_facing"},
	"target_date":    {"target_date", "migration_date", "due_date"},
	"notes":          {"notes", "comments", "short_description", "description"},
	"status":         {"install_status", "operational_status", "lifecycle_status", "status", "state", "hardware_status"},
	"fisma_id":       {"fisma_id", "fisma_system_id", "fisma_identifier", "u_fisma_id", "fisma", "emass_id", "system_id"},
	"fips199":        {"fips_199", "fips199", "fips_199_categorization", "fips_199_impact", "security_categorization", "impact_level", "u_fips_199"},
	"hva":            {"hva", "high_value_asset", "is_hva", "u_hva", "u_high_value_asset"},
	"platform":       {"platform", "shared_component", "is_platform", "u_platform", "u_shared_component"},
	"pqc_support":    {"pqc_support", "pqc_capable", "post_quantum_support", "pq_support", "u_pqc_support", "u_pqc_capable"},
	"hosting":        {"hosting", "hosting_environment", "hosting_model", "deployment_model", "u_hosting"},
	"os":             {"os", "operating_system", "os_version", "os_name"},
}

// Asset columns and how their values become patterns.
var assetAliases = []struct {
	names []string
	kind  string // host, bucket, location
}{
	{[]string{"host", "hostname", "host_name", "server", "fqdn", "dns_name", "ip", "ip_address", "name_server", "ci", "configuration_item", "asset", "asset_name"}, "host"},
	{[]string{"bucket", "s3_bucket", "bucket_name"}, "bucket"},
	{[]string{"location", "pattern", "path", "share", "url", "endpoint", "repository", "repo", "database"}, "location"},
}

func normColumn(s string) string {
	s = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(s, "\uFEFF")))
	return strings.NewReplacer(" ", "_", ".", "_", "-", "_").Replace(s)
}

// Import reads a CSV or a ServiceNow JSON export ({"records": [...]},
// {"result": [...]} or a plain array of objects).
func Import(data []byte, o ImportOptions) (*Imported, error) {
	rows, header, err := readRows(data)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, errors.New("import: no rows")
	}
	cols := map[string]int{} // normalized name → index
	for i, h := range header {
		if _, dup := cols[normColumn(h)]; !dup {
			cols[normColumn(h)] = i
		}
	}
	pick := func(explicit string, role string) (int, string, error) {
		if explicit != "" {
			i, ok := cols[normColumn(explicit)]
			if !ok {
				return -1, "", fmt.Errorf("import: no column %q (columns: %s)", explicit, strings.Join(header, ", "))
			}
			return i, header[i], nil
		}
		for _, a := range columnAliases[role] {
			if i, ok := cols[a]; ok {
				return i, header[i], nil
			}
		}
		return -1, "", nil
	}
	res := &Imported{Columns: map[string]string{}}
	idx := map[string]int{}
	for _, role := range []string{"app", "owner", "team", "business_unit", "classification", "exposure", "target_date", "notes", "status", "fisma_id", "fips199", "hva", "hosting", "os", "platform", "pqc_support"} {
		explicit := map[string]string{"app": o.AppColumn, "owner": o.OwnerColumn, "team": o.TeamColumn}[role]
		i, name, err := pick(explicit, role)
		if err != nil {
			return nil, err
		}
		idx[role] = i
		if i >= 0 {
			res.Columns[role] = name
		}
	}
	type assetCol struct {
		i    int
		kind string
	}
	var assets []assetCol
	if len(o.AssetColumns) > 0 {
		for _, c := range o.AssetColumns {
			i, ok := cols[normColumn(c)]
			if !ok {
				return nil, fmt.Errorf("import: no column %q (columns: %s)", c, strings.Join(header, ", "))
			}
			assets = append(assets, assetCol{i, assetKind(normColumn(c))})
		}
	} else {
		for _, g := range assetAliases {
			for _, n := range g.names {
				if i, ok := cols[n]; ok && i != idx["app"] {
					assets = append(assets, assetCol{i, g.kind})
				}
			}
		}
		// A configuration-item export names the machine in "name" and the
		// application in another column: then "name" is a host.
		if i, ok := cols["name"]; ok && idx["app"] >= 0 && idx["app"] != i {
			assets = append(assets, assetCol{i, "host"})
		}
	}
	if idx["app"] < 0 {
		if i, ok := cols["name"]; ok && len(assets) > 0 && assets[0].i != i {
			idx["app"], res.Columns["app"] = i, header[i] // an application export: name is the application
		} else if idx["team"] >= 0 {
			idx["app"], res.Columns["app"] = idx["team"], header[idx["team"]]
			res.Warnings = append(res.Warnings, fmt.Sprintf("no application column: grouping by %q", header[idx["team"]]))
		} else {
			return nil, fmt.Errorf("import: no application column (looked for %s); name one", strings.Join(columnAliases["app"][:5], ", "))
		}
	}
	if len(assets) == 0 {
		return nil, fmt.Errorf("import: no host, bucket or location column (columns: %s)", strings.Join(header, ", "))
	}
	var assetNames []string
	for _, a := range assets {
		assetNames = append(assetNames, header[a.i])
	}
	res.Columns["assets"] = strings.Join(assetNames, ", ")

	get := func(row []string, i int) string {
		if i < 0 || i >= len(row) {
			return ""
		}
		return strings.TrimSpace(row[i])
	}
	byID := map[string]*System{}
	byKey := map[string]string{} // application name key → system id
	var order []string
	warned := map[string]bool{}
	warn := func(key, msg string) {
		if !warned[key] && len(res.Warnings) < 50 {
			warned[key] = true
			res.Warnings = append(res.Warnings, msg)
		}
	}
	owners := map[string]map[string]int{} // system → spelling → rows
	for n, row := range rows {
		res.Rows++
		if retired(get(row, idx["status"])) {
			// A decommissioned machine's name may be reused by a new one.
			res.Retired++
			continue
		}
		app := get(row, idx["app"])
		var pats []string
		for _, a := range assets {
			for _, v := range splitList(get(row, a.i)) {
				if p := toPattern(v, a.kind); p != "" {
					pats = append(pats, p)
				} else if strings.ContainsAny(v, "*?") || strings.Trim(v, "/. ") == "" {
					warn("catchall:"+v, fmt.Sprintf("row %d: %q would match everything; skipped", n+2, v))
				}
			}
		}
		if app == "" || len(pats) == 0 {
			res.Skipped++
			continue
		}
		res.RowAssets = append(res.RowAssets, pats)
		// Rows of one application share its name (as letters and digits
		// of any script, ignoring case and punctuation); distinct names
		// never share a system, even when their ids would be the same
		// ("Платежи" and "Кадры", "Café" and "Caf").
		key := nameKey(app)
		id, known := byKey[key]
		if !known {
			id = slug(app)
			if id == "" {
				id = "app-" + shortHash(key, 8)
			}
			for n := 0; byID[id] != nil; n++ {
				id = slug(app)
				if id == "" {
					id = "app"
				}
				id = fmt.Sprintf("%s-%s", id, shortHash(fmt.Sprint(key, n), 6))
			}
			byKey[key] = id
			if slug(app) != "" && id != slug(app) {
				warn("idclash:"+id, fmt.Sprintf("%s: another application has a name that gives the same id %q; this one is %q", app, slug(app), id))
			}
		}
		s := byID[id]
		if s == nil {
			s = &System{ID: id, Name: app, Source: o.Source}
			byID[id] = s
			order = append(order, id)
		}
		owner := get(row, idx["owner"])
		if owner != "" && !RealOwner(owner) {
			warn("placeholder:"+strings.ToLower(owner), fmt.Sprintf("row %d: owner %q names nobody; left empty", n+2, owner))
			owner = ""
		}
		if owner != "" {
			if s.Owner == "" {
				s.Owner = owner
				owners[id] = map[string]int{}
			} else if !strings.EqualFold(s.Owner, owner) {
				warn("owner:"+id, fmt.Sprintf("%s: rows name different owners (%s, %s); using %s", app, s.Owner, owner, s.Owner))
			}
			if strings.EqualFold(s.Owner, owner) {
				owners[id][owner]++
			}
		}
		if bu := get(row, idx["business_unit"]); bu != "" && s.BusinessUnit == "" {
			s.BusinessUnit = bu
		}
		if team := get(row, idx["team"]); team != "" && s.Team == "" {
			s.Team = team
		}
		if c := get(row, idx["classification"]); c != "" {
			if cl, ok := normClassification(c); ok {
				if classifications[cl] > classifications[s.Classification] {
					s.Classification = cl // the most sensitive row wins
				}
			} else {
				warn("class:"+c, fmt.Sprintf("row %d: classification %q not recognized (use public, internal, confidential or restricted)", n+2, c))
			}
		}
		if e := get(row, idx["exposure"]); e != "" {
			if ex, ok := normExposure(e); ok {
				if exposures[ex] > exposures[s.Exposure] {
					s.Exposure = ex
				}
			} else {
				warn("exp:"+e, fmt.Sprintf("row %d: exposure %q not recognized (use internet, third-party, backup or internal)", n+2, e))
			}
		}
		if d := get(row, idx["target_date"]); d != "" && s.TargetDate == "" {
			if len(d) >= 10 && validDate(d[:10]) {
				s.TargetDate = d[:10]
			} else {
				warn("date:"+d, fmt.Sprintf("row %d: target date %q is not YYYY-MM-DD", n+2, d))
			}
		}
		if v := get(row, idx["fisma_id"]); v != "" && s.FISMAID == "" {
			s.FISMAID = v
		}
		if v := get(row, idx["fips199"]); v != "" {
			if f, ok := normFIPS199(v); ok {
				if fipsRank[f] > fipsRank[s.FIPS199] {
					s.FIPS199 = f // the highest impact among its rows
				}
			} else {
				warn("fips:"+v, fmt.Sprintf("row %d: FIPS 199 level %q not recognized (use low, moderate or high)", n+2, v))
			}
		}
		if v := get(row, idx["pqc_support"]); v != "" {
			if yes, ok := normYesNo(v); ok {
				// One row that cannot support it is enough to plan a replacement.
				if !yes {
					s.PQCSupport = "no"
				} else if s.PQCSupport == "" {
					s.PQCSupport = "yes"
				}
			}
		}
		if v := get(row, idx["platform"]); v != "" {
			if yes, ok := normYesNo(v); ok && yes {
				s.Platform = true // a shared component: it owns places it shares
			}
		}
		if v := get(row, idx["hva"]); v != "" {
			if yes, ok := normYesNo(v); ok {
				if yes {
					s.HVA = "yes"
				} else if s.HVA == "" {
					s.HVA = "no"
				}
			}
		}
		for _, f := range []struct {
			field *string
			v     string
		}{{&s.Hosting, get(row, idx["hosting"])}, {&s.OS, get(row, idx["os"])}} {
			switch {
			case f.v == "":
			case *f.field == "":
				*f.field = f.v
			case !strings.EqualFold(*f.field, f.v):
				*f.field = "mixed"
			}
		}
		for _, p := range pats {
			if !contains(s.Patterns, p) {
				s.Patterns = append(s.Patterns, p)
				res.Assets++
			}
		}
	}
	for _, id := range order {
		s := byID[id]
		// The spelling most rows use ("Priya Shah" over "priya shah").
		best := 0
		for spelling, n := range owners[id] {
			if n > best || (n == best && spelling < s.Owner) {
				s.Owner, best = spelling, n
			}
		}
		sort.Strings(s.Patterns)
		if s.Owner == "" {
			warn("noowner:"+id, fmt.Sprintf("%s: no owner in the import", s.Name))
		}
		res.Systems = append(res.Systems, *s)
	}
	if len(res.Systems) == 0 {
		return nil, fmt.Errorf("import: none of %d rows had both an application and an asset", res.Rows)
	}
	return res, nil
}

var fipsRank = map[string]int{"": 0, "low": 1, "moderate": 2, "high": 3}

func normFIPS199(v string) (string, bool) {
	v = strings.ToLower(strings.TrimSpace(v))
	switch {
	case strings.Contains(v, "high"):
		return "high", true
	case strings.Contains(v, "mod") || v == "medium":
		return "moderate", true
	case strings.Contains(v, "low"):
		return "low", true
	}
	return "", false
}

func normYesNo(v string) (yes, ok bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "yes", "y", "true", "1", "hva":
		return true, true
	case "no", "n", "false", "0":
		return false, true
	}
	return false, false
}

// retired reports whether a status value marks an asset as gone.
func retired(v string) bool {
	v = strings.ToLower(v)
	for _, w := range []string{"retired", "decommission", "disposed", "absent", "stolen", "end of life"} {
		if strings.Contains(v, w) {
			return true
		}
	}
	return false
}

func assetKind(col string) string {
	for _, g := range assetAliases {
		if contains(g.names, col) {
			return g.kind
		}
	}
	return "location"
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func splitList(v string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(v, func(r rune) bool { return r == ';' || r == ',' || r == '\n' || r == '|' }) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

var hostRe = regexp.MustCompile(`^[A-Za-z0-9*?]([A-Za-z0-9*?.-]*[A-Za-z0-9*?])?$|^[0-9a-fA-F:]+$`)

// toPattern turns a cell into a location pattern, or "" for a value that
// is empty or would match everything (such as "*").
func toPattern(v, kind string) string {
	p := rawPattern(v, kind)
	if catchAll(p) {
		return ""
	}
	return p
}

// catchAll reports whether a pattern would claim findings it has no name
// for: a host or bucket made only of wildcards and dots, or a blanket path.
func catchAll(p string) bool {
	if k, name, ok := strings.Cut(p, ":"); ok && (k == "host" || k == "bucket") {
		return strings.Trim(name, "*?.- ") == ""
	}
	return p == "" || everything(p)
}

func rawPattern(v, kind string) string {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > 512 || !utf8.ValidString(v) {
		return ""
	}
	if strings.HasPrefix(v, "host:") || strings.HasPrefix(v, "bucket:") {
		return v
	}
	switch kind {
	case "bucket":
		b := strings.TrimPrefix(v, "s3://")
		b, _, _ = strings.Cut(b, "/")
		return "bucket:" + b
	case "host":
		if hostRe.MatchString(v) {
			return "host:" + strings.ToLower(v)
		}
		if h := locationHost(v); h != "" {
			return "host:" + h
		}
		return ""
	}
	// A location: URLs of web services become hosts; others stay as written.
	if scheme, _, ok := strings.Cut(v, "://"); ok && (scheme == "http" || scheme == "https") {
		if h := locationHost(v); h != "" {
			return "host:" + h
		}
	}
	if strings.HasPrefix(v, "s3://") {
		if rest := strings.TrimPrefix(v, "s3://"); !strings.Contains(strings.Trim(rest, "/"), "/") {
			return "bucket:" + strings.Trim(rest, "/")
		}
	}
	if !strings.Contains(v, "://") && !strings.HasPrefix(v, "/") && !strings.Contains(v, `\`) && hostRe.MatchString(v) && strings.Contains(v, ".") {
		return "host:" + strings.ToLower(v) // a bare host name in a location column
	}
	return withoutPassword(v)
}

// withoutPassword drops the password from a URL's user information
// (postgres://app:secret@db/x becomes postgres://app@db/x): scans report
// locations without it, and a planning file must not keep it.
func withoutPassword(v string) string {
	scheme, rest, ok := strings.Cut(v, "://")
	if !ok {
		return v
	}
	auth, path := rest, ""
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		auth, path = rest[:i], rest[i:]
	}
	at := strings.LastIndex(auth, "@")
	if at < 0 {
		return v
	}
	name, _, hasPw := strings.Cut(auth[:at], ":")
	if !hasPw {
		return v
	}
	return scheme + "://" + name + auth[at:] + path
}

// nameKey identifies an application by its name: lower-case letters and
// digits of any script, other characters as single dashes.
func nameKey(s string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.Is(unicode.Mn, r) {
			b.WriteRune(r)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	return strings.TrimRight(b.String(), "-")
}

// shortHash is the first n hex digits of the SHA-256 of s.
func shortHash(s string, n int) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])[:n]
}

// slug is an application's id: lower-case ASCII letters, digits and
// dashes, or "" for a name with none (an id is then made from a hash of
// the name, so names in other scripts stay distinct).
func slug(s string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	out := strings.TrimRight(b.String(), "-")
	if len(out) > 64 {
		out = strings.TrimRight(out[:64], "-")
	}
	return out
}

func normClassification(v string) (string, bool) {
	v = strings.ToLower(strings.TrimSpace(v))
	switch {
	case strings.Contains(v, "restricted"), strings.Contains(v, "secret"), strings.Contains(v, "highly"), strings.Contains(v, "critical"):
		return "restricted", true
	case strings.Contains(v, "confidential"), strings.Contains(v, "sensitive"), strings.Contains(v, "private"), v == "pii", v == "phi":
		return "confidential", true
	case strings.Contains(v, "internal"):
		return "internal", true
	case strings.Contains(v, "public"):
		return "public", true
	}
	return "", false
}

func normExposure(v string) (string, bool) {
	v = strings.ToLower(strings.TrimSpace(v))
	switch {
	case v == "true" || v == "yes" || strings.Contains(v, "internet") || strings.Contains(v, "external") || strings.Contains(v, "public"):
		return "internet", true
	case strings.Contains(v, "third") || strings.Contains(v, "partner") || strings.Contains(v, "vendor"):
		return "third-party", true
	case strings.Contains(v, "backup") || strings.Contains(v, "archive"):
		return "backup", true
	case v == "false" || v == "no" || strings.Contains(v, "internal"):
		return "internal", true
	}
	return "", false
}

// readRows returns the header and rows of a CSV or JSON export.
func readRows(data []byte) ([][]string, []string, error) {
	t := bytes.TrimSpace(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")))
	if len(t) > 0 && (t[0] == '{' || t[0] == '[') {
		return readJSON(t)
	}
	r := csv.NewReader(bytes.NewReader(t))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	if first, _, _ := bytes.Cut(t, []byte("\n")); bytes.Count(first, []byte(";")) > bytes.Count(first, []byte(",")) {
		r.Comma = ';' // spreadsheet exports in many locales
	} else if bytes.Count(first, []byte("\t")) > bytes.Count(first, []byte(",")) {
		r.Comma = '\t'
	}
	header, err := r.Read()
	if err != nil {
		return nil, nil, fmt.Errorf("import: reading the header: %w", err)
	}
	var rows [][]string
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("import: %w", err)
		}
		rows = append(rows, rec)
	}
	return rows, header, nil
}

func readJSON(t []byte) ([][]string, []string, error) {
	var records []map[string]any
	if t[0] == '[' {
		if err := json.Unmarshal(t, &records); err != nil {
			return nil, nil, fmt.Errorf("import: %w", err)
		}
	} else {
		var wrap map[string]json.RawMessage
		if err := json.Unmarshal(t, &wrap); err != nil {
			return nil, nil, fmt.Errorf("import: %w", err)
		}
		raw, ok := wrap["records"]
		if !ok {
			raw, ok = wrap["result"]
		}
		if !ok {
			return nil, nil, errors.New(`import: JSON must be an array of records, or an object with "records" or "result"`)
		}
		if err := json.Unmarshal(raw, &records); err != nil {
			return nil, nil, fmt.Errorf("import: %w", err)
		}
	}
	keys := map[string]bool{}
	for _, rec := range records {
		for k := range rec {
			keys[k] = true
		}
	}
	var header []string
	for k := range keys {
		header = append(header, k)
	}
	sort.Strings(header)
	var rows [][]string
	for _, rec := range records {
		row := make([]string, len(header))
		for i, k := range header {
			row[i] = jsonCell(rec[k])
		}
		rows = append(rows, row)
	}
	return rows, header, nil
}

// jsonCell renders a ServiceNow value: a string, or a reference object with
// display_value (sysparm_display_value=all) or value.
func jsonCell(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case map[string]any:
		for _, k := range []string{"display_value", "name", "value"} {
			if s, ok := x[k].(string); ok && s != "" {
				return s
			}
		}
		return ""
	case []any:
		var parts []string
		for _, e := range x {
			if s := jsonCell(e); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ";")
	case bool:
		if x {
			return "true"
		}
		return "false"
	default:
		return fmt.Sprint(x)
	}
}

// MergeResult says what a merge did.
type MergeResult struct {
	Added, Updated, Removed int
	// Kept counts systems of an earlier import of the same source that
	// were kept although the new file lacks them, because it shares no
	// application with that import (it looks like a different export).
	Kept int
	// Warnings explain what was kept or renamed rather than overwritten.
	Warnings []string
}

// Merge adds imported systems to a plan configuration. Systems from an
// earlier import of the same source are replaced (so re-importing a newer
// export removes what is gone from it). A system written by hand, or by
// another import, is never overwritten: if the import has an application
// of the same name, the import only fills in what that system lacks and
// adds its places; if the name differs, the imported one gets its own id.
// Exceptions and vendors are untouched.
func Merge(c *Config, imported []System, source string) (merged *Config, added, updated, removed int) {
	m, r := MergeReport(c, imported, source)
	return m, r.Added, r.Updated, r.Removed
}

// MergeReport is Merge, with warnings about what was kept or renamed.
func MergeReport(c *Config, imported []System, source string) (*Config, MergeResult) {
	var res MergeResult
	out := *c
	byID := map[string]System{}
	fromSource := 0
	for _, s := range c.Systems {
		byID[s.ID] = s
		if source != "" && s.Source == source {
			fromSource++
		}
	}
	// A re-import that shares no application with the previous import of
	// this source (of two or more applications) is most likely a different
	// export given the same name (two files called cmdb.csv): it must not
	// remove the other's systems.
	overlap := false
	for _, s := range imported {
		if old, ok := byID[s.ID]; ok && old.Source == source {
			overlap = true
		}
	}
	keepOld := fromSource >= 2 && !overlap
	seen := map[string]bool{}
	var systems []System
	for _, s := range imported {
		s.Source = source
		old, ok := byID[s.ID]
		if ok && old.Source != source && nameKey(old.Name) != nameKey(s.Name) {
			// Another application that happens to have the same id: the
			// imported one gets an id of its own, the same on every import.
			base := s.ID
			for n := 0; ; n++ {
				s.ID = fmt.Sprintf("%s-%s", base, shortHash(fmt.Sprint(nameKey(s.Name), "\x00", n), 6))
				if prev, used := byID[s.ID]; used {
					if prev.Source == source && nameKey(prev.Name) == nameKey(s.Name) {
						break // imported before under this id
					}
					continue
				}
				if !seen[s.ID] {
					break
				}
			}
			if _, before := byID[s.ID]; !before {
				res.Warnings = append(res.Warnings, fmt.Sprintf("%s: id %q is already used by %q (%s), which was kept; imported as %q", s.Name, base, old.Name, describeSource(old.Source), s.ID))
			}
			old, ok = byID[s.ID]
		}
		switch {
		case !ok:
			res.Added++
		case old.Source == source && source != "":
			// The previous import of this source: replaced, keeping what
			// people added to it.
			if s.TargetDate == "" {
				s.TargetDate = old.TargetDate
			}
			if old.Platform {
				s.Platform = true // a platform owner marked by hand stays one
			}
			if s.Notes == "" {
				s.Notes = old.Notes
			}
			if s.SecrecyYears == 0 {
				s.SecrecyYears = old.SecrecyYears
			}
			if s.Classification == "" {
				s.Classification = old.Classification
			}
			if s.Exposure == "" {
				s.Exposure = old.Exposure
			}
			if s.BusinessUnit == "" {
				s.BusinessUnit = old.BusinessUnit // access set by hand stays
			}
			res.Updated++
		case nameKey(old.Name) == nameKey(s.Name) && !seen[s.ID]:
			// The same application, written by hand or by another import:
			// what is there stays; the import fills gaps and adds places.
			k := fillSystem(old, s, &res.Warnings)
			seen[s.ID] = true
			systems = append(systems, k)
			res.Updated++
			continue
		default:
			// The same id and name used twice in the import itself.
			res.Warnings = append(res.Warnings, fmt.Sprintf("%s: listed twice with id %q; the first was kept", s.Name, s.ID))
			continue
		}
		seen[s.ID] = true
		systems = append(systems, s)
	}
	for _, s := range c.Systems {
		if seen[s.ID] {
			continue
		}
		if source != "" && s.Source == source && !keepOld {
			res.Removed++ // gone from the newer export
			continue
		}
		if source != "" && s.Source == source {
			res.Kept++
		}
		systems = append(systems, s)
	}
	if res.Kept > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("this file shares no application with the earlier import %q, so it looks like a different export: its %d application(s) were kept. Give each export its own source name so a re-import replaces only its own", source, res.Kept))
	}
	sort.SliceStable(systems, func(i, j int) bool { return systems[i].Name < systems[j].Name })
	out.Systems = systems
	return &out, res
}

func describeSource(src string) string {
	if src == "" {
		return "written by hand"
	}
	return src
}

// fillSystem adds an import's data to a system that was written by hand
// or by another import: fields it lacks are filled, its places are added,
// and where both have a value its own stays (with a warning if they
// differ).
func fillSystem(have, im System, warnings *[]string) System {
	conflict := func(field, a, b string) {
		if a != "" && b != "" && !strings.EqualFold(a, b) && len(*warnings) < 50 {
			*warnings = append(*warnings, fmt.Sprintf("%s: %s is %q in the planning file and %q in the import; kept %q", have.Name, field, a, b, a))
		}
	}
	fill := func(field string, dst *string, v string) {
		conflict(field, *dst, v)
		if *dst == "" {
			*dst = v
		}
	}
	fill("owner", &have.Owner, im.Owner)
	fill("team", &have.Team, im.Team)
	fill("business unit", &have.BusinessUnit, im.BusinessUnit)
	fill("classification", &have.Classification, im.Classification)
	fill("exposure", &have.Exposure, im.Exposure)
	fill("target date", &have.TargetDate, im.TargetDate)
	fill("FISMA id", &have.FISMAID, im.FISMAID)
	fill("FIPS 199 level", &have.FIPS199, im.FIPS199)
	fill("high value asset", &have.HVA, im.HVA)
	fill("hosting", &have.Hosting, im.Hosting)
	fill("operating system", &have.OS, im.OS)
	fill("post-quantum support", &have.PQCSupport, im.PQCSupport)
	if have.Notes == "" {
		have.Notes = im.Notes
	}
	if have.SecrecyYears == 0 {
		have.SecrecyYears = im.SecrecyYears
	}
	have.Platform = have.Platform || im.Platform
	for _, p := range im.Patterns {
		if !contains(have.Patterns, p) {
			have.Patterns = append(have.Patterns, p)
		}
	}
	return have
}
