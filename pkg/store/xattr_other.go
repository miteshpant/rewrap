//go:build !linux

package store

func copyXattrs(src, dst string) error { return nil }
