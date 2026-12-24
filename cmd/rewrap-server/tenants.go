// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"fmt"
	"log/slog"
	"os"

	"github.com/miteshpant/rewrap/server"
	"github.com/miteshpant/rewrap/server/tenants"
)

// openTenants starts one server per tenant behind a host router.
func openTenants(path string, log *slog.Logger) (*tenants.Router, error) {
	cfg, err := tenants.Load(path)
	if err != nil {
		return nil, err
	}
	r, err := tenants.New(cfg, func(t tenants.Tenant) (*server.Server, error) {
		tok := ""
		if t.AdminTokenEnv != "" {
			tok = os.Getenv(t.AdminTokenEnv)
		}
		s, err := server.New(server.Config{DBPath: t.DB, AuditKeyFile: t.AuditKey, AdminToken: tok, KeepScans: t.KeepScans,
			PublicOutbound: !t.PrivateOutbound, Logger: log.With("tenant", t.ID)})
		if err != nil {
			return nil, err
		}
		if err := loadExtensionsFrom(s, t.EEConfig); err != nil {
			s.Close()
			return nil, err
		}
		if g := s.GeneratedAdminToken(); g != "" {
			fmt.Fprintf(os.Stderr, "\n  Tenant %s admin token (shown once, stored hashed): %s\n  Set %s to choose your own.\n\n", t.ID, g, orDefault(t.AdminTokenEnv, "admin_token_env"))
		}
		return s, nil
	})
	if err != nil {
		return nil, err
	}
	log.Info("serving tenants", "count", len(cfg.Tenants))
	return r, nil
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}
