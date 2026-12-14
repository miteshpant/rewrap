package auditx

import (
	"encoding/json"
	"encoding/xml"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/miteshpant/rewrap/server/api"
)

// The SIEM content in integrations/ matches what the server sends: the
// actions it searches for are ones the code records, and the Sentinel
// table's columns are the rows' keys.
func TestSIEMContentMatchesCode(t *testing.T) {
	root := filepath.Join("..", "..")
	actions := recordedActions(t, root)
	used := regexp.MustCompile(`[aA]ction\s*(?:==|=)\s*"([^"]+)"`)
	inList := regexp.MustCompile(`Action in \(([^)]*)\)`)
	quoted := regexp.MustCompile(`"([^"]+)"`)
	files, _ := filepath.Glob(filepath.Join(root, "integrations", "splunk", "rewrap", "default", "*.conf"))
	more, _ := filepath.Glob(filepath.Join(root, "integrations", "sentinel", "analytics", "*.yaml"))
	views, _ := filepath.Glob(filepath.Join(root, "integrations", "splunk", "rewrap", "default", "data", "ui", "views", "*.xml"))
	files = append(append(files, more...), views...)
	if len(files) < 6 {
		t.Fatalf("SIEM content missing: %v", files)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var found []string
		for _, m := range used.FindAllStringSubmatch(string(b), -1) {
			found = append(found, m[1])
		}
		for _, l := range inList.FindAllStringSubmatch(string(b), -1) {
			for _, q := range quoted.FindAllStringSubmatch(l[1], -1) {
				found = append(found, q[1])
			}
		}
		for _, a := range found {
			if strings.HasSuffix(a, "*") {
				continue // a wildcard
			}
			if !actions[a] {
				t.Errorf("%s searches for action %q, which the server never records", filepath.Base(f), a)
			}
		}
		if strings.HasSuffix(f, ".xml") {
			if err := xml.Unmarshal(b, new(struct{})); err != nil {
				t.Errorf("%s: %v", f, err)
			}
		}
		if strings.HasSuffix(f, ".conf") && !strings.Contains(string(b), "rewrap:audit") && !strings.HasSuffix(f, "app.conf") {
			t.Errorf("%s does not use the rewrap:audit sourcetype", f)
		}
	}

	var arm struct {
		Variables struct {
			StreamName string                  `json:"streamName"`
			Columns    []struct{ Name string } `json:"columns"`
		} `json:"variables"`
	}
	b, err := os.ReadFile(filepath.Join(root, "integrations", "sentinel", "azuredeploy.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &arm); err != nil {
		t.Fatal(err)
	}
	var cols, keys []string
	for _, c := range arm.Variables.Columns {
		cols = append(cols, c.Name)
	}
	for k := range AzureRow(api.AuditEntry{}) {
		keys = append(keys, k)
	}
	sort.Strings(cols)
	sort.Strings(keys)
	if strings.Join(cols, ",") != strings.Join(keys, ",") || arm.Variables.StreamName != "Custom-RewrapAudit_CL" {
		t.Errorf("Sentinel columns %v, rows send %v (stream %s)", cols, keys, arm.Variables.StreamName)
	}
}

// recordedActions finds the actions the code passes to the audit log.
func recordedActions(t *testing.T, root string) map[string]bool {
	re := regexp.MustCompile(`\.Audit(?:Read)?\([^;\n]*?,\s*"([a-z_]+\.[a-z_.]+)"`)
	out := map[string]bool{}
	filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules") {
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, "_test.go") {
			b, _ := os.ReadFile(p)
			for _, m := range re.FindAllStringSubmatch(string(b), -1) {
				out[m[1]] = true
			}
		}
		return nil
	})
	if len(out) < 10 {
		t.Fatalf("found only %d recorded actions", len(out))
	}
	return out
}
