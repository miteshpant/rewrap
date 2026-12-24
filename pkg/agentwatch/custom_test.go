// SPDX-License-Identifier: FSL-1.1-ALv2

package agentwatch

import (
	"path/filepath"
	"strings"
	"testing"
)

const acme = `{"families": [
  {"id": "custom-acme-assist", "name": "Acme Assist", "vendor": "Acme (internal)",
   "executables": ["acme-assist"],
   "command_markers": ["acme_assist/main.py"],
   "configs": [{"path": "~/.acme-assist/config.json", "mcp": true}, {"path": "{appdata}/AcmeAssist"}]}]}`

func TestCustomFamily(t *testing.T) {
	fams, err := ParseFamilies([]byte(acme))
	if err != nil || len(fams) != 1 || !fams[0].Custom {
		t.Fatalf("%v %+v", err, fams)
	}
	for _, goos := range []string{"linux", "darwin", "windows"} {
		h := t.TempDir()
		write(t, filepath.Join(h, ".acme-assist", "config.json"), `{"mcpServers":{"wiki":{"command":"wiki-mcp","env":{"WIKI_TOKEN":"`+secret+`"}}}}`)
		r := scanWith(t, goos, h, fams, nil)
		a, ok := byFamily(r, "ana")["custom-acme-assist"]
		if !ok || !a.Installed || a.Name != "Acme Assist" || len(a.MCPServers) != 1 || len(a.Credentials) != 1 {
			t.Errorf("%s: %+v", goos, a)
		}
		if a.Capabilities.Approval != "unknown" || a.Capabilities.Reads != "user" {
			t.Errorf("%s: a custom agent's approval is unknown and it reads what its user reads: %+v", goos, a.Capabilities)
		}
	}
	// {appdata} follows each operating system's layout.
	h := t.TempDir()
	write(t, filepath.Join(h, "Library", "Application Support", "AcmeAssist", "state"), "x")
	if _, ok := byFamily(scanWith(t, "darwin", h, fams, nil), "ana")["custom-acme-assist"]; !ok {
		t.Error("{appdata} on macOS")
	}
	// Running: by executable, and by command-line marker.
	h = t.TempDir()
	r := scanWith(t, "linux", h, fams, []RawProcess{
		{PID: 7, User: "ana", Exe: "/opt/acme/bin/acme-assist", Cmdline: "/opt/acme/bin/acme-assist --token " + secret},
		{PID: 8, User: "ana", Exe: "python3", Cmdline: "python3 /opt/acme/acme_assist/main.py"},
		{PID: 9, User: "ana", Exe: "python3", Cmdline: "python3 other.py"},
	})
	a := byFamily(r, "ana")["custom-acme-assist"]
	if !a.Running || len(a.Processes) != 2 {
		t.Fatalf("running: %+v", a)
	}
	// Without the file, nothing is found.
	if _, ok := byFamily(scanWith(t, "linux", h, nil, []RawProcess{{PID: 7, User: "ana", Exe: "acme-assist", Cmdline: "acme-assist"}}), "ana")["custom-acme-assist"]; ok {
		t.Error("found without the families file")
	}
}

func scanWith(t *testing.T, goos, h string, fams []Family, procs []RawProcess) *Report {
	t.Helper()
	r, err := Scan(Options{GOOS: goos, Homes: []Home{{User: "ana", Path: h}}, Families: fams, NoProcesses: procs == nil,
		Processes: func() ([]RawProcess, error) { return procs, nil }})
	if err != nil {
		t.Fatal(err)
	}
	if b := strings.Join(r.Notes, " "); strings.Contains(b, secret) {
		t.Fatal("secret in notes")
	}
	return r
}

func TestFamiliesFileRefusesMistakes(t *testing.T) {
	for _, bad := range []string{
		`{"families":[{"id":"acme","name":"A","executables":["a"]}]}`,                                                                          // no custom- prefix
		`{"families":[{"id":"custom-claude-code","name":"A","executables":["a"]},{"id":"custom-claude-code","name":"B","executables":["b"]}]}`, // duplicate
		`{"families":[{"id":"custom-a","executables":["a"]}]}`,                                                                                 // no name
		`{"families":[{"id":"custom-a","name":"A"}]}`,                                                                                          // nothing to recognize it by
		`{"families":[{"id":"custom-a","name":"A","executables":["/usr/bin/a"]}]}`,                                                             // a path, not a name
		`{"families":[{"id":"custom-a","name":"A","command_markers":["py"]}]}`,                                                                 // marker too short
		`{"families":[{"id":"custom-a","name":"A","configs":[{"path":"/etc/a.json"}]}]}`,                                                       // outside the home
		`{"families":[{"id":"custom-a","name":"A","configs":[{"path":"~/../../etc/a.json"}]}]}`,                                                // escapes the home
		`{"families":[{"id":"custom-a","name":"A","executable":["a"]}]}`,                                                                       // typo in a field
	} {
		if _, err := ParseFamilies([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestPolicyNamesCustomFamilies(t *testing.T) {
	p, err := ParsePolicy([]byte(`{"allowed_families":["claude-code","custom-acme-assist"],"min_versions":{"custom-acme-assist":"2.0"}}`), "x")
	if err != nil || len(p.AllowedFamilies) != 2 {
		t.Fatalf("%v %+v", err, p)
	}
	if _, err := ParsePolicy([]byte(`{"allowed_families":["claude"]}`), "x"); err == nil {
		t.Error("a typo in a built-in family accepted")
	}
	if _, err := ParsePolicy([]byte(`{"min_versions":{"cursr":"1.0"}}`), "x"); err == nil {
		t.Error("a typo in min_versions accepted")
	}
}
