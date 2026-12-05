package store

import (
	"context"
	"errors"
	"io"
)

// Errors for conditional replacement.
var (
	// ErrChanged means the object changed since its version was read: a
	// concurrent writer must not be overwritten with stale content.
	ErrChanged = errors.New("store: object changed during migration; it was left as is (run again to migrate the new version)")
	// ErrHardLinked means the file has other names; replacing one name
	// would split it into two different files.
	ErrHardLinked = errors.New("store: file has more than one hard link; migrate it manually (replacing one name would split it from the others)")
)

// Versioned stores can replace an object only if it is unchanged.
type Versioned interface {
	// Version returns an opaque identity of the object's current content.
	Version(ctx context.Context, key string) (string, error)
	// PutIf replaces the object only if its version still equals version
	// (ErrChanged otherwise), keeping its attributes.
	PutIf(ctx context.Context, key string, r io.Reader, size int64, version string) error
}

// Stager stores say where to stage a candidate file for key, so that
// replacing it is cheap (a rename on the same filesystem).
type Stager interface {
	TempDir(key string) string
}
