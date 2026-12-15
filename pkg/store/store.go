// Package store abstracts the places Rewrap scans and migrates: local
// directories and S3-compatible object stores.
package store

import (
	"context"
	"fmt"
	"io"
	"strings"
)

// Object is one item in a store.
type Object struct {
	Key  string
	Size int64
	// Err is set for entries that could not be examined (for example an
	// unreadable directory). Scans count them as errors so coverage gaps are
	// visible instead of silently skipped.
	Err error
	// Skip, when set, says why a walked entry was not examined: a symbolic
	// link or special file inside a tree. Scans pass over it; migrations
	// report it, so nothing in the tree is left out silently.
	Skip string
	// Leftover marks a staging file of an interrupted Rewrap run (see
	// IsStagingName). Scans read it like any other file; migrations report
	// it instead of changing it.
	Leftover bool
}

// Store is a flat namespace of objects addressed by slash-separated keys.
type Store interface {
	// URL returns a human-readable location for key.
	URL(key string) string
	// Walk calls fn for every object. Returning an error stops the walk.
	Walk(ctx context.Context, fn func(Object) error) error
	// ReadHead returns up to n leading bytes and any storage-level
	// encryption labels (e.g. S3 server-side encryption).
	ReadHead(ctx context.Context, key string, n int) ([]byte, map[string]string, error)
	// Open streams the whole object.
	Open(ctx context.Context, key string) (io.ReadCloser, error)
	// Put creates or atomically replaces an object.
	Put(ctx context.Context, key string, r io.Reader, size int64) error
	// Delete removes an object.
	Delete(ctx context.Context, key string) error
}

// Open returns the store for a location: "s3://bucket/prefix", "file:///dir"
// or a plain path to a directory or single file.
func Open(ctx context.Context, location string) (Store, error) {
	switch {
	case strings.HasPrefix(location, "s3://"):
		return OpenS3(ctx, location)
	case strings.HasPrefix(location, "sqlite://"), strings.HasPrefix(location, "postgres://"),
		strings.HasPrefix(location, "postgresql://"), strings.HasPrefix(location, "mysql://"):
		return OpenSQL(ctx, location)
	case strings.HasPrefix(location, "file://"):
		return OpenFS(strings.TrimPrefix(location, "file://"))
	case strings.Contains(location, "://"):
		return nil, fmt.Errorf("store: unsupported location %q (use a path, s3://, sqlite://, postgres:// or mysql://)", location)
	}
	return OpenFS(location)
}
