// SPDX-License-Identifier: FSL-1.1-ALv2

package plan

import (
	"bytes"
	"encoding/csv"
	"os"
	"strings"
	"testing"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

func TestFederalInventory(t *testing.T) {
	cmdb := "Application,Owner,Support group,Host name,FISMA ID,FIPS 199 impact,High value asset,Hosting environment,Operating system\n" +
		"Benefits Portal,Priya Shah,Web Team,ben-01,AG-0042,High,Yes,Cloud (FedRAMP),RHEL 9\n" +
		"Benefits Portal,Priya Shah,Web Team,ben-02,AG-0042,Moderate,No,Cloud (FedRAMP),RHEL 9\n" +
		"Archive,Tom Becker,Records,arc-01,,Low,No,On-premises,Windows 2019\n" +
		"Intranet,Ana Ruiz,Workplace,intra-01,AG-0100,,,On-premises,Ubuntu 22.04\n"
	im, err := Import([]byte(cmdb), ImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ben := system(t, im.Systems, "benefits-portal")
	if ben.FISMAID != "AG-0042" || ben.FIPS199 != "high" || ben.HVA != "yes" || ben.Hosting != "Cloud (FedRAMP)" || ben.OS != "RHEL 9" {
		t.Fatalf("CMDB fields: %+v", ben)
	}
	cfg, _, _, _ := Merge(&Config{}, im.Systems, "cmdb")
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	f := func(loc, format string, algs ...string) scan.Finding {
		var as []algo.Info
		for _, a := range algs {
			as = append(as, algo.Classify(a))
		}
		return scan.Finding{Location: loc, Format: format, Algorithms: as, Risk: algo.RiskHigh, QuantumVulnerable: true}
	}
	results := []*scan.Result{
		{Source: "tls://ben-01", Secrecy: 10, Findings: []scan.Finding{
			f("tls://ben-01.agency.gov:443", "TLS endpoint", "ECDH-P256", "ECDSA-P256"),
			f("tls://ben-02.agency.gov:443", "TLS endpoint", "ECDH-P256", "RSA-2048"),
		}},
		{Source: "/srv", Host: "arc-01", Secrecy: 10, Findings: []scan.Finding{
			f("/srv/records/2019.gpg", scan.FormatOpenPGP, "RSA-2048", "AES-256-GCM"),
			f("/srv/records/2020.gpg", scan.FormatOpenPGP, "RSA-2048", "AES-256-GCM"),
			f("/srv/keys/svc.pem", scan.FormatPrivateKey, "RSA-2048"),
			{Location: "/srv/new.rwp", Format: scan.FormatRWP, Algorithms: []algo.Info{algo.Classify("X25519MLKEM768")}, Risk: algo.RiskNone},
		}},
		{Source: "/data", Host: "intra-01", Findings: []scan.Finding{f("/data/cert.crt", scan.FormatCertificate, "RSA-2048")}},
		{Source: "/x", Host: "shadow-7", Findings: []scan.Finding{f("/x/k.pem", scan.FormatPrivateKey, "P-384")}},
	}
	exceptions := []Exception{{ID: "EX-1", Pattern: "/srv/records/2019.gpg", Reason: "r", Approver: "a", Expires: "2099-01-01"}}
	rows, sum := FederalInventory(results, cfg.Systems, exceptions, nil)

	type k struct{ sys, alg, fn string }
	got := map[k]FederalRow{}
	for _, r := range rows {
		got[k{r.System, r.Algorithm, r.Function}] = r
	}
	// The HVA, high-impact system comes first.
	if rows[0].System != "Benefits Portal" || rows[0].HVA != "yes" || rows[0].FIPS199 != "high" || rows[0].FISMAID != "AG-0042" {
		t.Fatalf("first row: %+v", rows[0])
	}
	ecdh := got[k{"Benefits Portal", "ECDH-P256", "Key establishment"}]
	if ecdh.Instances != 2 || ecdh.KeyLength != "256" || ecdh.ProtectYrs != 10 || ecdh.Hosting != "Cloud (FedRAMP)" || ecdh.Owner != "Priya Shah" {
		t.Fatalf("ECDH row: %+v", ecdh)
	}
	if r := got[k{"Benefits Portal", "ECDSA-P256", "Digital signature"}]; r.Instances != 1 {
		t.Fatalf("ECDSA row: %+v", r)
	}
	pgp := got[k{"Archive", "RSA-2048", "Key establishment"}]
	if pgp.Instances != 2 || pgp.Accepted != 1 || pgp.KeyLength != "2048" || pgp.Formats[0] != scan.FormatOpenPGP || pgp.OS != "Windows 2019" {
		t.Fatalf("archive RSA key transport row: %+v", pgp)
	}
	if r := got[k{"Archive", "RSA-2048", "Key establishment and digital signature"}]; r.Instances != 1 {
		t.Fatalf("archive private key row: %+v", r)
	}
	for _, r := range rows {
		if r.Algorithm == "AES-256-GCM" || r.Algorithm == "X25519MLKEM768" {
			t.Fatalf("a quantum-safe algorithm is in the inventory: %+v", r)
		}
	}
	shadow := rows[len(rows)-1]
	if !shadow.Unassigned || !strings.Contains(shadow.System, "shadow-7") || shadow.KeyLength != "384" {
		t.Fatalf("unassigned row: %+v", shadow)
	}
	if sum.Systems != 3 || sum.Unassigned != 1 || strings.Join(sum.MissingFISMA, ",") != "Archive" ||
		strings.Join(sum.MissingFIPS199, ",") != "Intranet" || strings.Join(sum.MissingHVA, ",") != "Intranet" {
		t.Fatalf("summary: %+v", sum)
	}
	if s := sum.String(); !strings.Contains(s, "Missing a FISMA system ID for 1 system(s): Archive.") || !strings.Contains(s, "1 instance(s) are in no system") {
		t.Fatalf("summary text:\n%s", s)
	}

	var buf bytes.Buffer
	if err := WriteFederalCSV(&buf, rows); err != nil {
		t.Fatal(err)
	}
	recs, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(recs[0], "|") != strings.Join(FederalCSVHeader, "|") || len(recs) != len(rows)+1 || recs[1][0] != "1" || recs[1][1] != "AG-0042" {
		t.Fatalf("csv: %v", recs[:2])
	}
	if last := recs[len(recs)-1]; !strings.Contains(last[len(last)-1], "No system in the CMDB") {
		t.Fatalf("unassigned note: %v", last)
	}
}

func TestFederalCSVGuardsFormulas(t *testing.T) {
	var buf bytes.Buffer
	WriteFederalCSV(&buf, []FederalRow{{System: "=HYPERLINK(\"x\")", Owner: "+1", Algorithm: "RSA-2048"}})
	if !strings.Contains(buf.String(), "'=HYPERLINK") || !strings.Contains(buf.String(), ",'+1,") {
		t.Fatalf("formula not guarded: %s", buf.String())
	}
}

// The dummy Acme CMDB has no federal columns: the inventory still builds,
// and says exactly what is missing.
func TestFederalInventoryAcme(t *testing.T) {
	b, err := os.ReadFile("testdata/acme/cmdb_ci_server.json")
	if err != nil {
		t.Fatal(err)
	}
	im, _ := Import(b, ImportOptions{})
	res := &scan.Result{Source: "/srv", Host: "pay-api-01", Findings: []scan.Finding{{Location: "/srv/a.pem", Format: scan.FormatPrivateKey, Algorithms: []algo.Info{algo.Classify("RSA-2048")}, QuantumVulnerable: true, Risk: algo.RiskCritical}}}
	rows, sum := FederalInventory([]*scan.Result{res}, im.Systems, nil, nil)
	if len(rows) != 1 || rows[0].System != "Payments API" || rows[0].OS == "" || len(sum.MissingFISMA) != 1 {
		t.Fatalf("rows %+v summary %+v", rows, sum)
	}
}

// Imported scans may name algorithms without classifying them.
func TestFederalInventoryClassifiesBareNames(t *testing.T) {
	res := &scan.Result{Source: "x", Findings: []scan.Finding{{Location: "tls://a:443", Format: "TLS endpoint", Algorithms: []algo.Info{{Name: "RSA-2048"}, {Name: "ML-KEM-768"}}}}}
	rows, _ := FederalInventory([]*scan.Result{res}, nil, nil, nil)
	if len(rows) != 1 || rows[0].Algorithm != "RSA-2048" || rows[0].Function != "Key establishment" {
		t.Fatalf("rows: %+v", rows)
	}
}
