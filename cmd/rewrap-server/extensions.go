// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"

	"github.com/miteshpant/rewrap/ee"
	"github.com/miteshpant/rewrap/server"
)

// loaders build the server's extensions: single sign-on, users and roles,
// compliance packs, planning, audit export and forwarding (configured with
// REWRAP_EE_CONFIG; see docs/team-features.md).
var loaders []func() ([]server.Extension, error)

func init() {
	loaders = append(loaders, func() ([]server.Extension, error) {
		var cfg ee.Config
		if path := os.Getenv("REWRAP_EE_CONFIG"); path != "" {
			c, err := ee.Load(path)
			if err != nil {
				return nil, err
			}
			cfg = c
		}
		return ee.Extensions(cfg)
	})
}

func loadExtensions(s *server.Server) error {
	for _, load := range loaders {
		exts, err := load()
		if err != nil {
			return err
		}
		if err := s.Use(exts...); err != nil {
			return err
		}
	}
	return nil
}
