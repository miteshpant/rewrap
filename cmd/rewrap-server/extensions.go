// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"os"

	"github.com/miteshpant/rewrap/ee"
	"github.com/miteshpant/rewrap/server"
)

// loaders build the server's extensions: single sign-on, users and roles,
// compliance packs, planning, audit export and forwarding (configured with
// REWRAP_EE_CONFIG; see docs/team-features.md).
var loaders []func(eeConfig string) ([]server.Extension, error)

func init() {
	loaders = append(loaders, func(path string) ([]server.Extension, error) {
		var cfg ee.Config
		if path != "" {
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
	return loadExtensionsFrom(s, os.Getenv("REWRAP_EE_CONFIG"))
}

// loadExtensionsFrom loads the extensions with a given team configuration
// file (each tenant has its own).
func loadExtensionsFrom(s *server.Server, eeConfig string) error {
	for _, load := range loaders {
		exts, err := load(eeConfig)
		if err != nil {
			return err
		}
		if err := s.Use(exts...); err != nil {
			return err
		}
	}
	return nil
}
