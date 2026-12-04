//go:build ee

// Rewrap Enterprise extensions, compiled in with `-tags ee`. See ee/LICENSE.

package main

import (
	"os"

	"github.com/miteshpant/rewrap/ee"
	"github.com/miteshpant/rewrap/server"
)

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
