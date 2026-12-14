//go:build !linux

package store

import "os"

func copyXattrs(src string, dst *os.File) error { return nil }
