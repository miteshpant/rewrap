//go:build !rewrap_scanner && !rewrap_remediator && !rewrap_finder && !rewrap_agentwatch

// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/pkg/tickets/trackertest"
)

// The dummy Acme company end to end on the command line: import its CMDB,
// preview tickets, open them in ServiceNow, and run again without changes.
func TestTicketsSyncAcme(t *testing.T) {
	dir := t.TempDir()
	planPath := filepath.Join(dir, "plan.json")
	if r := cli(t, "", "owners", "import", "../../pkg/plan/testdata/acme/cmdb_ci_server.json", "--plan", planPath); r.code != 0 {
		t.Fatalf("owners import: %s %s", r.stdout, r.stderr)
	}
	var estate []struct {
		Host string `json:"host"`
		App  string `json:"app"`
	}
	b, _ := os.ReadFile("../../pkg/plan/testdata/acme/estate.json")
	json.Unmarshal(b, &estate)
	var scans []string
	for i, m := range estate {
		res := scan.Result{Source: "/srv", Host: m.Host, Findings: []scan.Finding{{Location: "/srv/" + m.Host + "/backup.gpg", Risk: algo.RiskCritical, QuantumVulnerable: true, Algorithms: []algo.Info{algo.Classify("RSA-2048")}}}}
		p := filepath.Join(dir, fmt.Sprintf("scan%03d.json", i))
		jb, _ := json.Marshal(res)
		os.WriteFile(p, jb, 0o644)
		scans = append(scans, p)
	}

	groups := map[string]string{}
	for _, g := range []string{"Payments Platform", "Digital Channels", "People Systems", "Data Platform", "Messaging", "Network", "Identity", "Storage Ops",
		"Sales Systems", "Finance Systems", "Operations", "Workplace", "Engineering Productivity", "SRE", "Integrations", "Telephony", "Security Operations"} {
		groups[g] = "grp-" + g
	}
	sn := &trackertest.ServiceNow{Token: "t", Groups: groups}
	srv := httptest.NewServer(sn)
	defer srv.Close()
	t.Setenv("REWRAP_SERVICENOW_TOKEN", "t")
	state := filepath.Join(dir, "state.json")
	sync := func(extra ...string) result {
		args := append([]string{"tickets", "sync", "--plan", planPath, "--servicenow", srv.URL, "--state", state, "--default-group", "Security Operations", "--max-new", "100"}, extra...)
		return cli(t, "", append(args, scans...)...)
	}

	r := sync()
	if r.code != 0 || !strings.Contains(r.stdout, "Nothing was changed in servicenow") || sn.Writes != 0 {
		t.Fatalf("preview: %d %s %s (writes %d)", r.code, r.stdout, r.stderr, sn.Writes)
	}
	r = sync("--apply", "--unassigned")
	if r.code != 0 {
		t.Fatalf("apply: %s %s", r.stdout, r.stderr)
	}
	creates := strings.Count(r.stdout, "create ")
	// TR-16: an applied sync ends with what it did.
	if !strings.Contains(r.stdout, fmt.Sprintf("servicenow: %d created", creates)) {
		t.Fatalf("no closing summary:\n%s", r.stdout)
	}
	sn.Lock()
	records := len(sn.Records)
	var shadow int
	for _, rec := range sn.Records {
		if strings.HasPrefix(rec["correlation_id"], "rewrap:unowned:") {
			shadow++
		}
	}
	sn.Unlock()
	// 25 applications have findings (one with no owner), plus one ticket per
	// machine no application claims (3 shadow IT, 4 without an application).
	if creates != 32 || records != 32 || shadow != 7 {
		t.Fatalf("created %d tickets (%d records, %d unowned):\n%s", creates, records, shadow, r.stdout)
	}
	if r = sync("--apply", "--unassigned"); r.code != 0 || !strings.Contains(r.stdout, "Nothing to change") {
		t.Fatalf("second run: %s %s", r.stdout, r.stderr)
	}
	if r := cli(t, "", "tickets", "sync", "--plan", planPath, scans[0]); r.code != 2 {
		t.Fatalf("no tracker named: %d", r.code)
	}
}

func TestBoardFederal(t *testing.T) {
	dir := t.TempDir()
	planPath := filepath.Join(dir, "plan.json")
	os.WriteFile(filepath.Join(dir, "cmdb.csv"), []byte("Application,Owner,Host name,FISMA ID,FIPS 199,HVA\nPortal,Ann,web-01,AG-1,Moderate,No\n"), 0o644)
	if r := cli(t, "", "owners", "import", filepath.Join(dir, "cmdb.csv"), "--plan", planPath); r.code != 0 {
		t.Fatal(r.stderr)
	}
	res := scan.Result{Source: "tls://web-01", Findings: []scan.Finding{{Location: "tls://web-01:443", Format: "TLS endpoint", Algorithms: []algo.Info{algo.Classify("ECDH-P256")}, QuantumVulnerable: true, Risk: algo.RiskHigh}}}
	b, _ := json.Marshal(res)
	sp := filepath.Join(dir, "s.json")
	os.WriteFile(sp, b, 0o644)
	r := cli(t, "", "board", "--config", planPath, "--format", "federal", sp)
	if r.code != 0 || !strings.Contains(r.stdout, "1,AG-1,Portal,moderate,no,ECDH-P256,256,Key establishment,TLS endpoint,1,") || !strings.Contains(r.stderr, "1 rows: 1 instances") {
		t.Fatalf("federal: %d\n%s\n%s", r.code, r.stdout, r.stderr)
	} // The M-26-15 migration plan: the endpoint negotiated no TLS version
	// label here, so it does not meet the TLS 1.3 requirement, and there is no
	// evidence either way about post-quantum support.
	r = cli(t, "", "board", "--config", planPath, "--format", "federal-plan", sp)
	if r.code != 0 || !strings.Contains(r.stdout, "1,AG-1,Portal,moderate,no,1,1,0,Review,") || !strings.Contains(r.stdout, "does not meet") || !strings.Contains(r.stderr, "1 systems: 0 to fix in place, 0 to replace, 1 to review.") {
		t.Fatalf("federal-plan: %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
}

// Tracker credentials are never sent over plain http to another machine,
// and a state file that cannot be written is an error.
func TestTicketsSyncRefusesPlainHTTPAndReportsStateErrors(t *testing.T) {
	dir := t.TempDir()
	planPath := filepath.Join(dir, "plan.json")
	os.WriteFile(planPath, []byte(`{"systems": [{"id": "pay", "name": "Payments", "owner": "Priya", "patterns": ["/srv/pay"]}]}`), 0o644)
	scanPath := filepath.Join(dir, "scan.json")
	b, _ := json.Marshal(scan.Result{Source: "/srv", Findings: []scan.Finding{{Location: "/srv/pay/k.pem", Risk: algo.RiskCritical, QuantumVulnerable: true}}})
	os.WriteFile(scanPath, b, 0o644)
	t.Setenv("REWRAP_SERVICENOW_TOKEN", "t")
	t.Setenv("REWRAP_JIRA_EMAIL", "a@b")
	t.Setenv("REWRAP_JIRA_TOKEN", "t")
	for _, args := range [][]string{{"--servicenow", "http://acme.service-now.com"}, {"--jira", "http://acme.atlassian.net", "--project", "SEC"}, {"--servicenow", "acme.service-now.com"}} {
		r := cli(t, "", append(append([]string{"tickets", "sync", "--plan", planPath}, args...), scanPath)...)
		if r.code == 0 || !strings.Contains(r.stderr+r.stdout, "https") {
			t.Fatalf("%v accepted: %+v", args, r)
		}
	}
	sn := &trackertest.ServiceNow{Token: "t", Groups: map[string]string{}}
	srv := httptest.NewServer(sn)
	defer srv.Close()
	state := filepath.Join(dir, "no-such-dir", "state.json")
	r := cli(t, "", "tickets", "sync", "--plan", planPath, "--servicenow", srv.URL, "--state", state, "--apply", scanPath)
	if r.code == 0 || !strings.Contains(r.stderr, "could not be written") {
		t.Fatalf("state write error ignored: %+v", r)
	}
}
