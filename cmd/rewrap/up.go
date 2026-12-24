//go:build !rewrap_scanner && !rewrap_remediator && !rewrap_finder && !rewrap_agentwatch

// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"context"
	"fmt"
	"time"

	"github.com/miteshpant/rewrap"
	"github.com/miteshpant/rewrap/internal/stack"
)

type upRunner interface {
	stack.Runner
	Check(ctx context.Context) error
}

// newUpRunner is replaced in tests.
var newUpRunner = func(e *env) upRunner { return stack.Docker{Stdout: e.stderr, Stderr: e.stderr} }

func cmdUp(e *env, args []string) error {
	fs := newFlags(e, "up")
	dir := fs.String("dir", stack.DefaultDir(), "where the installation lives (compose.yml, .env, config)")
	scanDir := fs.String("scan", "", "folder the agent scans, read-only (default: generated demo data)")
	port := fs.Int("port", 0, "web UI port on 127.0.0.1 (default 8080, or the installation's)")
	image := fs.String("image", "", "container image (default "+stack.DefaultImage(rewrap.Version)+")")
	noScan := fs.Bool("no-scan", false, "start everything but skip the first scan")
	noStart := fs.Bool("no-start", false, "only write the files; start later with docker compose up -d")
	wait := fs.Duration("wait", 3*time.Minute, "how long each step may take")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return exitError{exitUsage, "up takes no arguments; use --scan <folder>"}
	}
	start := time.Now()
	img := *image
	if img == "" {
		// An existing installation keeps its image unless --image is given.
		if img = stack.Image(*dir); img == "" {
			img = stack.DefaultImage(rewrap.Version)
		} else if note := stack.ImageNote(img, rewrap.Version); note != "" {
			fmt.Fprintln(e.stdout, note)
		}
	}
	s, err := stack.Prepare(stack.Options{Dir: *dir, Image: img, Port: *port, ScanDir: *scanDir})
	if err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Installation: %s\n", s.Dir)
	if *noStart {
		fmt.Fprintf(e.stdout, "Files written. Start with: docker compose --project-directory %s up -d, then run rewrap up again to register the agent.\n", s.Dir)
		return nil
	}
	r := newUpRunner(e)
	if err := r.Check(e.ctx); err != nil {
		return err
	}
	res, err := stack.Up(e.ctx, s, r, stack.UpOptions{NoScan: *noScan, Wait: *wait, Log: e.stdout})
	if err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "\nRewrap is running (%s).\n\n", time.Since(start).Round(time.Second))
	fmt.Fprintf(e.stdout, "  Open:         %s\n", s.URL())
	fmt.Fprintf(e.stdout, "  Sign in with: the admin token in %s/.env (REWRAP_ADMIN_TOKEN)\n", s.Dir)
	scanned := s.ScanDir
	if s.Demo {
		scanned += " (demo data)"
	}
	fmt.Fprintf(e.stdout, "  Agent scans:  %s\n", scanned)
	if res.Scan != nil {
		sum := res.Scan.Summary
		fmt.Fprintf(e.stdout, "  First scan:   score %d/100, %d objects, %d with cryptography, %d quantum-vulnerable\n",
			res.Scan.Score, sum.Objects, sum.Findings, sum.QuantumVulnerable)
	}
	fmt.Fprintf(e.stdout, "\nScan another folder:  rewrap up --scan <folder>\n")
	fmt.Fprintf(e.stdout, "Stop:                 docker compose --project-directory %s down\n", s.Dir)
	fmt.Fprintf(e.stdout, "Delete everything:    docker compose --project-directory %s down -v, then remove the folder\n", s.Dir)
	return nil
}
