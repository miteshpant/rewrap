package winstore

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

// Template is an AD CS certificate template: what every certificate issued
// from it gets.
type Template struct {
	Name          string // cn
	DisplayName   string
	Forest        string // from the DN: corp.example.com
	SchemaVersion int
	Algorithm     string // RSA, ECDSA_P256, ECDH_P384, DSA, ...
	MinKeySize    int
	Hash          string // SHA256, SHA1, ... ("" when not set: the CA's default)
	Validity      time.Duration
	EKUs          []string
	Providers     []string // pKIDefaultCSPs, without their priority

	EnrolleeSuppliesSubject bool
	ManagerApproval         bool
	AuthorizedSignatures    int
}

// Extended key usages that let a certificate authenticate a user or machine.
var authEKUs = map[string]string{
	"1.3.6.1.5.5.7.3.2":      "Client Authentication",
	"1.3.6.1.5.2.3.4":        "PKINIT Client Authentication",
	"1.3.6.1.4.1.311.20.2.2": "Smart Card Logon",
	"2.5.29.37.0":            "Any Purpose",
}

// ParseLDIF reads templates from an ldifde export of
// CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,...
func ParseLDIF(r io.Reader) ([]Template, error) {
	var entries []map[string][][]byte
	cur := map[string][][]byte{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	var line string
	flush := func() error {
		if line == "" {
			return nil
		}
		key, val, ok := strings.Cut(line, ":")
		line = ""
		if !ok {
			return fmt.Errorf("winstore: LDIF line without a colon: %q", key)
		}
		key = strings.ToLower(strings.TrimSpace(key))
		var v []byte
		switch {
		case strings.HasPrefix(val, ":"):
			b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(val[1:]))
			if err != nil {
				return fmt.Errorf("winstore: LDIF %s: %w", key, err)
			}
			v = b
		case strings.HasPrefix(val, "<"):
			return fmt.Errorf("winstore: LDIF %s: values read from URLs are not supported", key)
		default:
			v = []byte(strings.TrimPrefix(val, " "))
		}
		cur[key] = append(cur[key], v)
		return nil
	}
	end := func() {
		if len(cur) > 0 {
			entries = append(entries, cur)
		}
		cur = map[string][][]byte{}
	}
	for sc.Scan() {
		l := strings.TrimSuffix(sc.Text(), "\r")
		switch {
		case strings.HasPrefix(l, " "):
			line += l[1:] // continuation
			continue
		case strings.HasPrefix(l, "#"):
			continue
		}
		if err := flush(); err != nil {
			return nil, err
		}
		if l == "" {
			end()
			continue
		}
		line = l
	}
	if err := flush(); err != nil {
		return nil, err
	}
	end()
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return templatesFrom(entries), nil
}

// ParseADJSON reads the JSON written by the PowerShell query in ReadAD.
func ParseADJSON(b []byte) ([]Template, error) {
	b = bytes.TrimPrefix(bytes.TrimSpace(b), []byte("\ufeff"))
	var raw []map[string][]string
	if len(b) > 0 && b[0] == '{' { // one template: PowerShell drops the array
		var one map[string][]string
		if err := json.Unmarshal(b, &one); err != nil {
			return nil, err
		}
		raw = append(raw, one)
	} else if err := json.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("winstore: AD query output: %w", err)
	}
	var entries []map[string][][]byte
	for _, r := range raw {
		e := map[string][][]byte{}
		for k, vs := range r {
			k = strings.ToLower(k)
			for _, v := range vs {
				if s, ok := strings.CutPrefix(v, "b64:"); ok {
					d, err := base64.StdEncoding.DecodeString(s)
					if err != nil {
						return nil, err
					}
					e[k] = append(e[k], d)
				} else {
					e[k] = append(e[k], []byte(v))
				}
			}
		}
		if dn := e["distinguishedname"]; len(dn) > 0 {
			e["dn"] = dn
		}
		entries = append(entries, e)
	}
	return templatesFrom(entries), nil
}

func first(e map[string][][]byte, k string) string {
	if v := e[strings.ToLower(k)]; len(v) > 0 {
		return string(v[0])
	}
	return ""
}

func atoi(s string) int {
	n, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	return int(n)
}

func templatesFrom(entries []map[string][][]byte) []Template {
	var out []Template
	for _, e := range entries {
		isTemplate := false
		for _, oc := range e["objectclass"] {
			isTemplate = isTemplate || strings.EqualFold(string(oc), "pKICertificateTemplate")
		}
		if !isTemplate && first(e, "msPKI-Cert-Template-OID") == "" {
			continue
		}
		t := Template{
			Name:          first(e, "cn"),
			DisplayName:   first(e, "displayName"),
			SchemaVersion: atoi(first(e, "msPKI-Template-Schema-Version")),
			MinKeySize:    atoi(first(e, "msPKI-Minimal-Key-Size")),
		}
		if t.Name == "" {
			t.Name = first(e, "name")
		}
		t.Forest = forestOf(first(e, "dn"))
		if p := e[strings.ToLower("pKIExpirationPeriod")]; len(p) > 0 && len(p[0]) == 8 {
			// A negative interval in 100 ns units.
			t.Validity = time.Duration(-int64(binary.LittleEndian.Uint64(p[0]))) * 100
		}
		for _, v := range e[strings.ToLower("pKIExtendedKeyUsage")] {
			t.EKUs = append(t.EKUs, string(v))
		}
		for _, v := range e[strings.ToLower("pKIDefaultCSPs")] {
			_, name, ok := strings.Cut(string(v), ",")
			if !ok {
				name = string(v)
			}
			t.Providers = append(t.Providers, strings.TrimSpace(name))
		}
		// v3+ templates name their CNG algorithm here:
		// msPKI-Asymmetric-Algorithm`PZPWSTR`ECDSA_P256`msPKI-Hash-Algorithm`PZPWSTR`SHA256`...
		for _, v := range e[strings.ToLower("msPKI-RA-Application-Policies")] {
			parts := strings.Split(string(v), "`")
			for i := 0; i+2 < len(parts); i += 3 {
				switch parts[i] {
				case "msPKI-Asymmetric-Algorithm":
					t.Algorithm = strings.ToUpper(parts[i+2])
				case "msPKI-Hash-Algorithm":
					t.Hash = strings.ToUpper(parts[i+2])
				}
			}
		}
		if t.Algorithm == "" {
			t.Algorithm = "RSA"
			for _, p := range t.Providers {
				if strings.Contains(p, "DSS") {
					t.Algorithm = "DSA"
				}
			}
		}
		t.EnrolleeSuppliesSubject = atoi(first(e, "msPKI-Certificate-Name-Flag"))&0x1 != 0
		t.ManagerApproval = atoi(first(e, "msPKI-Enrollment-Flag"))&0x2 != 0
		t.AuthorizedSignatures = atoi(first(e, "msPKI-RA-Signature"))
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// forestOf turns ...,DC=corp,DC=example,DC=com into corp.example.com.
func forestOf(dn string) string {
	var parts []string
	for _, rdn := range strings.Split(dn, ",") {
		if k, v, ok := strings.Cut(strings.TrimSpace(rdn), "="); ok && strings.EqualFold(k, "DC") {
			parts = append(parts, strings.ToLower(v))
		}
	}
	return strings.Join(parts, ".")
}

// algorithmName maps a template's algorithm and key size to the name
// Rewrap classifies.
func (t Template) algorithmName() string {
	switch a := t.Algorithm; {
	case a == "RSA":
		if t.MinKeySize > 0 {
			return fmt.Sprintf("RSA-%d", t.MinKeySize)
		}
		return "RSA"
	case strings.HasPrefix(a, "ECDSA_") || strings.HasPrefix(a, "ECDH_"):
		kind, curve, _ := strings.Cut(a, "_")
		return kind + "-" + curve
	case a == "DSA":
		return "DSA"
	}
	return t.Algorithm
}

// TemplateFinding turns a template into a finding.
func TemplateFinding(t Template, o scan.Options) scan.Finding {
	forest := t.Forest
	if forest == "" {
		forest = "ad"
	}
	f := &scan.Finding{Location: "adcs://" + forest + "/template/" + t.Name, Format: FormatTemplate, Migrate: scan.MigrateManual, Labels: map[string]string{}}
	f.Labels["template"] = t.Name
	if t.DisplayName != "" {
		f.Labels["display_name"] = t.DisplayName
	}
	f.Labels["schema_version"] = strconv.Itoa(t.SchemaVersion)
	f.Labels["algorithm"] = t.Algorithm
	if t.MinKeySize > 0 {
		f.Labels["min_key_size"] = strconv.Itoa(t.MinKeySize)
	}
	if t.Hash != "" {
		f.Labels["hash"] = t.Hash
	}
	if t.Validity > 0 {
		f.Labels["validity_days"] = strconv.Itoa(int(t.Validity.Hours() / 24))
	}
	var ekus []string
	auth := len(t.EKUs) == 0 // no EKU: any purpose
	for _, e := range t.EKUs {
		if n, ok := authEKUs[e]; ok {
			ekus = append(ekus, n)
			auth = true
		} else {
			ekus = append(ekus, e)
		}
	}
	if len(ekus) > 0 {
		f.Labels["eku"] = strings.Join(ekus, ", ")
	}

	a := algo.Classify(t.algorithmName())
	if a.QuantumVulnerable {
		a.Advice = fmt.Sprintf("Every certificate issued from %q gets a %s key. Raise the minimum to RSA-3072 or ECDSA P-384 now, and plan a new template for ML-DSA once your CA can issue it; certificates last %s, so the template decides what is still in use years from now.", t.Name, t.algorithmName(), validityText(t.Validity))
	}
	f.Algorithms = append(f.Algorithms, a)
	switch t.Hash {
	case "SHA1", "MD5":
		f.Algorithms = append(f.Algorithms, algo.Classify(map[string]string{"SHA1": "SHA-1", "MD5": "MD5"}[t.Hash]))
	}
	var notes []string
	notes = append(notes, fmt.Sprintf("issues %s keys", t.algorithmName()))
	if t.Validity > 0 {
		notes = append(notes, "valid "+validityText(t.Validity))
	}
	if t.SchemaVersion == 1 {
		notes = append(notes, "version 1 template: legacy CryptoAPI providers only, it cannot use CNG algorithms; duplicate it as a newer version to change algorithms")
	}
	for _, p := range t.Providers {
		if strings.Contains(p, "Base Cryptographic Provider") {
			notes = append(notes, "allows the legacy "+p)
		}
	}
	if t.EnrolleeSuppliesSubject && auth && !t.ManagerApproval && t.AuthorizedSignatures == 0 {
		f.Labels["enrollee_supplies_subject"] = "yes"
		notes = append(notes, "enrollees choose the subject of an authentication certificate with no approval (the ESC1 pattern): anyone allowed to enroll can request a certificate as another user; review who can enroll")
		f.SetMinRisk(algo.RiskHigh)
	}
	f.Detail = strings.Join(notes, "; ")
	return *f.Finalize(o)
}

func validityText(d time.Duration) string {
	days := int(d.Hours() / 24)
	switch {
	case days == 0:
		return "the CA's default period"
	case days%365 == 0:
		return fmt.Sprintf("%d years", days/365)
	}
	return fmt.Sprintf("%d days", days)
}

// ScanTemplates turns templates into a scan result.
func ScanTemplates(source string, ts []Template, o scan.Options) *scan.Result {
	res := scan.NewResult(source, o)
	for _, t := range ts {
		res.Summary.Objects++
		res.Add(TemplateFinding(t, o), algo.RiskNone)
	}
	res.Finish()
	return res
}

// adQuery lists the certificate templates of the machine's forest as
// JSON, with the .NET directory classes every domain-joined Windows
// machine has (no RSAT needed). Read-only.
const adQuery = `$ErrorActionPreference = 'Stop'
$cfg = ([ADSI]'LDAP://RootDSE').configurationNamingContext
$base = [ADSI]("LDAP://CN=Certificate Templates,CN=Public Key Services,CN=Services," + $cfg)
$s = New-Object System.DirectoryServices.DirectorySearcher($base, '(objectClass=pKICertificateTemplate)')
$s.PageSize = 500
$out = @()
foreach ($r in $s.FindAll()) {
  $o = @{}
  foreach ($n in $r.Properties.PropertyNames) {
    $o[$n] = @($r.Properties[$n] | ForEach-Object { if ($_ -is [byte[]]) { 'b64:' + [Convert]::ToBase64String($_) } else { [string]$_ } })
  }
  $out += $o
}
ConvertTo-Json -InputObject $out -Depth 4 -Compress`

// ReadAD lists the forest's certificate templates (Windows, domain-joined).
func ReadAD(ctx context.Context) ([]Template, error) {
	if runtime.GOOS != "windows" {
		return nil, errors.New("winstore: reading templates from Active Directory needs a domain-joined Windows machine; elsewhere, export them with ldifde and pass the file")
	}
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", adQuery)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("winstore: reading templates from Active Directory: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return ParseADJSON(out)
}
