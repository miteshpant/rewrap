// SPDX-License-Identifier: AGPL-3.0-only

package main

import "github.com/miteshpant/rewrap/server"

// extensions is filled in by build-tagged files (see extensions_ee.go).
var extensions []server.Extension

func loadExtensions(s *server.Server) error { return s.Use(extensions...) }
