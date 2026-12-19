package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestSourceLists(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("REWRAP_TEST_DB_PW", "pw1")
	os.WriteFile(filepath.Join(dir, "east.json"), []byte(`{"version":1,"sources":[
	  {"type":"path","location":"/srv/data"},
	  {"type":"tls","location":"web.east:443"},
	  {"type":"postgres","location":"postgres://scanner@db.east:5432/app","credential":"env:REWRAP_TEST_DB_PW"}]}`), 0o600)
	cfgPath := filepath.Join(dir, "agent.json")
	os.WriteFile(cfgPath, []byte(`{"server":"https://rewrap.example","sources":["/srv/data"],"source_lists":["east.json"]}`), 0o600)
	c, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/srv/data", "tls://web.east:443", "postgres://scanner:pw1@db.east:5432/app"}
	if !slices.Equal(c.Sources, want) {
		t.Fatalf("sources %v, want %v", c.Sources, want)
	}
	a := &Agent{cfg: c}
	for _, s := range a.reportedSources() {
		if strings.Contains(s, "pw1") {
			t.Fatalf("a password from a source list is reported to the server: %v", a.reportedSources())
		}
	}
	os.WriteFile(filepath.Join(dir, "east.json"), []byte(`{"version":1,"sources":[{"type":"aws","location":"aws://111/eu-west-1"}]}`), 0o600)
	if _, err := LoadConfig(cfgPath); err == nil {
		t.Fatal("an aws source was given to an agent")
	}
}
