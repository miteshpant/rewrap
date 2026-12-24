// SPDX-License-Identifier: FSL-1.1-ALv2

package agentwatch

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestUnknownAgents(t *testing.T) {
	h := t.TempDir()
	write(t, h+"/.claude/settings.json", `{}`)
	procs := []RawProcess{
		{PID: 100, PPID: 1, User: "ana", Exe: "claude", Cmdline: "claude"},
		{PID: 101, PPID: 100, User: "ana", Exe: "npx", Cmdline: "npx -y @modelcontextprotocol/server-github"},  // Claude Code's own MCP server
		{PID: 102, PPID: 101, User: "ana", Exe: "node", Cmdline: "node /x/server-github/dist/index.js"},        // its grandchild
		{PID: 200, PPID: 1, User: "ana", Exe: "uvx", Cmdline: "uvx mcp-server-fetch --api " + secret},          // nobody known started it
		{PID: 300, PPID: 1, User: "ana", Exe: "/usr/local/bin/goose", Cmdline: "/usr/local/bin/goose session"}, // a tool not yet modelled
		{PID: 400, PPID: 1, User: "ana", Exe: "python3", Cmdline: "python3 bot.py", EnvNames: []string{"OPENAI_API_KEY"}},
		{PID: 401, PPID: 1, User: "ana", Exe: "/bin/zsh", Cmdline: "/bin/zsh -l", EnvNames: []string{"OPENAI_API_KEY"}}, // shells never count
		{PID: 500, PPID: 1, User: "ana", Exe: "node", Cmdline: "node server.js"},                                        // ordinary
		{PID: 501, PPID: 1, User: "ana", Exe: "python3", Cmdline: "python3 -m http.server"},                             // ordinary
		{PID: 600, PPID: 1, User: "carol", Exe: "goose", Cmdline: "goose"},                                              // home not read
	}
	r, err := Scan(Options{GOOS: "linux", Homes: []Home{{User: "ana", Path: h}}, NoSweep: true, Processes: func() ([]RawProcess, error) { return procs, nil }})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, u := range r.Unknown {
		got = append(got, u.Exe+"="+strings.Join(u.Signals, ","))
	}
	if g := strings.Join(got, " "); g != "uvx=mcp-server /usr/local/bin/goose=agent-tool:Goose python3=ai-api-key:OPENAI_API_KEY" {
		t.Errorf("unknown agents:\n%s", g)
	}
	for _, u := range r.Unknown {
		if rules(u.Violations) != "unknown-agents:low" {
			t.Errorf("%s: %s", u.Exe, rules(u.Violations))
		}
	}
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), secret) || strings.Contains(string(b), "mcp-server-fetch") {
		t.Fatal("a command line reached the report")
	}
	if len(r.AmbientKeys) != 0 {
		t.Errorf("ambient keys %+v", r.AmbientKeys)
	}
}

func TestAmbientAIKey(t *testing.T) {
	// The key is exported in ana's shell: every program has it. That alone
	// marks no process, and is reported once.
	var procs []RawProcess
	for i := 0; i < 8; i++ {
		procs = append(procs, RawProcess{PID: 10 + i, PPID: 1, User: "ana", Exe: "node", Cmdline: "node app.js", EnvNames: []string{"ANTHROPIC_API_KEY"}})
	}
	procs = append(procs, RawProcess{PID: 50, PPID: 1, User: "ana", Exe: "python3", Cmdline: "python3 x.py"})
	u, amb := unknownAgents(procs, map[int]bool{}, map[string]bool{"ana": true})
	if len(u) != 0 || len(amb) != 1 || amb[0].Name != "ANTHROPIC_API_KEY" || amb[0].Processes != 8 {
		t.Fatalf("%+v %+v", u, amb)
	}
}

func TestUnknownPolicy(t *testing.T) {
	u := UnknownAgent{PID: 1, User: "ana", Exe: "/usr/local/bin/goose", Signals: []string{"agent-tool:Goose"}}
	p, _ := ParsePolicy([]byte(`{"ignore_unknown":["goose"]}`), "x")
	if v := p.CheckUnknown(u); len(v) != 0 {
		t.Errorf("ignored executable reported: %+v", v)
	}
	p, _ = ParsePolicy([]byte(`{"unknown_agents":"off"}`), "x")
	if v := p.CheckUnknown(u); len(v) != 0 {
		t.Errorf("off still reports: %+v", v)
	}
	if _, err := ParsePolicy([]byte(`{"unknown_agents":"sometimes"}`), "x"); err == nil {
		t.Error("bad value accepted")
	}
}
