// Command rewrap-agent runs next to the data and executes jobs from a Rewrap
// server with local keys.
//
// SPDX-License-Identifier: FSL-1.1-ALv2
package main

import (
	"context"
	"flag"
	"fmt"
	"github.com/miteshpant/rewrap/pkg/store"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/miteshpant/rewrap"
	"github.com/miteshpant/rewrap/agent"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "enroll" {
		os.Exit(enroll(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}
	cfgPath := flag.String("config", os.Getenv("REWRAP_AGENT_CONFIG"), "agent config file (JSON)")
	once := flag.Bool("once", false, "send one heartbeat, run at most one job, and exit")
	version := flag.Bool("version", false, "print the version")
	flag.Parse()
	if *version {
		fmt.Println("rewrap-agent", rewrap.Version)
		return
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if *cfgPath == "" {
		fmt.Fprintln(os.Stderr, "rewrap-agent: --config is required (see docs/control-plane.md)")
		os.Exit(2)
	}
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		log.Error("config", "err", err)
		os.Exit(1)
	}
	a, err := agent.New(cfg, rewrap.Version)
	if err != nil {
		log.Error("config", "err", err)
		os.Exit(1)
	}
	a.Log = log
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *once {
		if _, err := a.RunOnce(ctx); err != nil {
			log.Error("run", "err", err)
			os.Exit(1)
		}
		return
	}
	log.Info("rewrap-agent started", "server", cfg.Server, "sources", redacted(cfg.Sources), "allow_migrate", cfg.AllowMigrate)
	if err := a.Run(ctx); err != nil && ctx.Err() == nil {
		log.Error("run", "err", err)
		os.Exit(1)
	}
}

func redacted(sources []string) []string {
	out := make([]string, len(sources))
	for i, s := range sources {
		out[i] = store.Redact(s)
	}
	return out
}
