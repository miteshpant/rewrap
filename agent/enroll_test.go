// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestEnroll(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "etc", "agent.json")
	// A packaged config the administrator has already edited is kept.
	os.MkdirAll(filepath.Dir(cfgPath), 0o755)
	os.WriteFile(cfgPath, []byte(`{"server":"https://old.example","sources":["/old"],"state_dir":"/var/lib/rewrap/agent","poll_interval":"15s"}`), 0o644)

	yes := true
	c, err := Enroll(Enrollment{ConfigPath: cfgPath, Server: "https://rewrap.example.com/", Sources: []string{"/srv/a", "/srv/b"},
		Token: " rwa_secret\n", AllowMigrate: &yes, Group: ""})
	if err != nil {
		t.Fatal(err)
	}
	if c.Server != "https://rewrap.example.com" || len(c.Sources) != 2 || !c.AllowMigrate || c.StateDir != "/var/lib/rewrap/agent" {
		t.Fatalf("config: %+v", c)
	}
	back, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if back.TokenFile != filepath.Join(filepath.Dir(cfgPath), "agent-token") || back.PollInterval != "15s" {
		t.Fatalf("written config: %+v", back)
	}
	b, _ := os.ReadFile(cfgPath)
	if strings.Contains(string(b), "rwa_secret") {
		t.Fatal("token written into the config")
	}
	tok, _ := os.ReadFile(back.TokenFile)
	if string(tok) != "rwa_secret\n" {
		t.Fatalf("token file: %q", tok)
	}
	if runtime.GOOS != "windows" {
		for _, p := range []string{cfgPath, back.TokenFile} {
			fi, _ := os.Stat(p)
			if fi.Mode().Perm()&0o007 != 0 {
				t.Errorf("%s is readable by others: %v", p, fi.Mode())
			}
		}
	}
	// The written config starts an agent.
	if _, err := New(back, "test"); err != nil {
		t.Fatal(err)
	}
}

func TestEnrollRefusesBadInput(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "agent.json")
	for name, e := range map[string]Enrollment{
		"no token":      {ConfigPath: cfg, Server: "https://x", Sources: []string{"/a"}},
		"two words":     {ConfigPath: cfg, Server: "https://x", Sources: []string{"/a"}, Token: "a b"},
		"plain http":    {ConfigPath: cfg, Server: "http://x.example", Sources: []string{"/a"}, Token: "t"},
		"no sources":    {ConfigPath: cfg, Server: "https://x", Token: "t"},
		"no server":     {ConfigPath: cfg, Sources: []string{"/a"}, Token: "t"},
		"unknown group": {ConfigPath: cfg, Server: "https://x", Sources: []string{"/a"}, Token: "t", Group: "no-such-group-rw"},
	} {
		if runtime.GOOS == "windows" && name == "unknown group" {
			continue
		}
		if _, err := Enroll(e); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := os.Stat(cfg); err == nil {
		t.Error("a refused enrollment wrote the config")
	}
}
