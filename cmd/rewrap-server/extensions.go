// SPDX-License-Identifier: AGPL-3.0-only

package main

import "github.com/miteshpant/rewrap/server"

// loaders are added by build-tagged files (extensions_ee.go with -tags ee).
var loaders []func() ([]server.Extension, error)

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
