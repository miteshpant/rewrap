// Command rewrap-server runs the Rewrap control plane (API and web UI).
//
// SPDX-License-Identifier: FSL-1.1-ALv2
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/miteshpant/rewrap"
	"github.com/miteshpant/rewrap/server"
)

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(key)); err == nil {
		return v
	}
	return def
}

func main() {
	if len(os.Args) > 1 {
		var run func([]string) error
		switch os.Args[1] {
		case "backup":
			run = backupCmd
		case "restore":
			run = restoreCmd
		}
		if run != nil {
			if err := run(os.Args[2:]); err != nil {
				if !errors.Is(err, flag.ErrHelp) {
					fmt.Fprintln(os.Stderr, "rewrap-server:", err)
				}
				os.Exit(1)
			}
			return
		}
	}
	addr := flag.String("addr", env("REWRAP_ADDR", ":8080"), "listen address")
	db := flag.String("db", env("REWRAP_DB", "rewrap.db"), "SQLite database file, or a postgres:// URL (password from PGPASSWORD or ~/.pgpass)")
	auditKey := flag.String("audit-key", os.Getenv("REWRAP_AUDIT_KEY_FILE"), "file holding the audit log key (default: <db>.audit-key; required with PostgreSQL)")
	cert := flag.String("tls-cert", os.Getenv("REWRAP_TLS_CERT"), "TLS certificate (PEM); serve HTTPS when set")
	key := flag.String("tls-key", os.Getenv("REWRAP_TLS_KEY"), "TLS private key (PEM)")
	tenantsFile := flag.String("tenants", os.Getenv("REWRAP_TENANTS"), "serve several organizations, each with its own database, from this JSON file (see docs/msp.md); --db is then unused")
	keepScans := flag.Int("keep-scans", envInt("REWRAP_KEEP_SCANS", 100), "scans kept per source (older ones are deleted); each holds its full result")
	version := flag.Bool("version", false, "print the version")
	flag.Parse()
	if *version {
		fmt.Println("rewrap-server", rewrap.Version)
		return
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	var handler http.Handler
	if *tenantsFile != "" {
		r, err := openTenants(*tenantsFile, log)
		if err != nil {
			log.Error("tenants", "err", err)
			os.Exit(1)
		}
		defer r.Close()
		handler = r
	}
	if handler == nil {
		s, err := server.New(server.Config{DBPath: *db, AuditKeyFile: *auditKey, AdminToken: os.Getenv("REWRAP_ADMIN_TOKEN"), DisableAdminToken: os.Getenv("REWRAP_DISABLE_ADMIN_TOKEN") == "1", KeepScans: *keepScans, Logger: log})
		if err != nil {
			log.Error("start", "err", err)
			os.Exit(1)
		}
		defer s.Close()
		if err := loadExtensions(s); err != nil {
			log.Error("extensions", "err", err)
			os.Exit(1)
		}
		if tok := s.GeneratedAdminToken(); tok != "" {
			fmt.Fprintf(os.Stderr, "\n  Admin token (shown once, stored hashed): %s\n  Set REWRAP_ADMIN_TOKEN to choose your own.\n\n", tok)
		}
		handler = s.Handler()
	}

	// Uploads of large scans are slow but bounded; idle connections are not kept forever.
	hs := &http.Server{Addr: *addr, Handler: handler, ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 5 * time.Minute, WriteTimeout: 5 * time.Minute, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 1 << 20}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		hs.Shutdown(shut)
	}()
	log.Info("rewrap-server listening", "addr", *addr, "tls", *cert != "", "version", rewrap.Version)
	var err error
	if *cert != "" {
		err = hs.ListenAndServeTLS(*cert, *key)
	} else {
		err = hs.ListenAndServe()
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("serve", "err", err)
		os.Exit(1)
	}
}
