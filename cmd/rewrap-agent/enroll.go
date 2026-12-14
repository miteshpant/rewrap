// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/miteshpant/rewrap/agent"
)

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

func defaultConfigPath() string {
	switch runtime.GOOS {
	case "windows":
		return `C:\ProgramData\Rewrap\agent.json`
	case "darwin":
		// Homebrew's etc, which the formula's service reads.
		prefix := os.Getenv("HOMEBREW_PREFIX")
		if prefix == "" {
			prefix = "/opt/homebrew"
			if runtime.GOARCH == "amd64" {
				prefix = "/usr/local"
			}
		}
		return prefix + "/etc/rewrap/agent.json"
	}
	return "/etc/rewrap/agent.json"
}

// enroll configures an installed agent: server, sources and token. The token
// is read from $REWRAP_AGENT_TOKEN or standard input, never from a flag, so
// it stays out of shell history and process listings.
func enroll(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rewrap-agent enroll", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", defaultConfigPath(), "agent config to create or update")
	server := fs.String("server", "", "Rewrap server URL, e.g. https://rewrap.example.com")
	var sources listFlag
	fs.Var(&sources, "source", "a folder, bucket, database, k8s:// cluster or traffic:// log folder the agent may scan (repeatable; replaces the configured list)")
	migrate := fs.Bool("allow-migrate", false, "let the server ask this agent to migrate (rewrite) data")
	insecure := fs.Bool("insecure-http", false, "allow a plain-HTTP server URL (testing only: the token is sent in cleartext)")
	group := fs.String("group", "", "group that may read the token and config (default rewrap, if it exists)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: rewrap-agent enroll --server URL --source PATH [--source PATH ...] [--allow-migrate]")
		fmt.Fprintln(stderr, "The agent token (from the server's Agents page) is read from REWRAP_AGENT_TOKEN or standard input.")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	token := os.Getenv("REWRAP_AGENT_TOKEN")
	if token == "" {
		if f, ok := stdin.(*os.File); ok {
			if fi, err := f.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
				fmt.Fprint(stderr, "Agent token: ")
			}
		}
		line, _ := bufio.NewReader(stdin).ReadString('\n')
		token = strings.TrimSpace(line)
	}
	e := agent.Enrollment{ConfigPath: *cfgPath, Server: *server, Sources: sources, Token: token,
		InsecureHTTP: *insecure, Group: *group}
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "allow-migrate" {
			e.AllowMigrate = migrate
		}
	})
	c, err := agent.Enroll(e)
	if err != nil {
		fmt.Fprintf(stderr, "rewrap-agent: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Enrolled: server %s, sources %s, migrations %s.\n", c.Server, strings.Join(c.Sources, ", "), map[bool]string{true: "allowed", false: "not allowed"}[c.AllowMigrate])
	fmt.Fprintf(stdout, "Config %s, token %s.\n", *cfgPath, c.TokenFile)
	switch runtime.GOOS {
	case "linux":
		fmt.Fprintln(stdout, "Start it:  sudo systemctl enable --now rewrap-agent")
		fmt.Fprintln(stdout, "Make sure the rewrap user can read each source (for example with setfacl or a group).")
	case "darwin":
		fmt.Fprintln(stdout, "Start it:  brew services start rewrap")
	case "windows":
		fmt.Fprintln(stdout, "Start it:  Set-Service RewrapAgent -StartupType Automatic; Start-Service RewrapAgent")
	}
	return 0
}
