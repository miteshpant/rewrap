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

// Derived stores give a new object the access of the object it was made
// from: an upgraded copy or an import next to the original.
type Derived interface {
	// PutNewFrom is PutNew, with the new object's permissions taken from
	// the existing object from: never more open than it, and with its
	// owner and group where the store can set them.
	PutNewFrom(ctx context.Context, key string, r io.Reader, size int64, from string) error
}

// ErrExists means a create-only write found an object already there.
var ErrExists = errors.New("store: object already exists")

// Exclusive stores can create an object only if it is absent, and delete
// one only if it is unchanged.
type Exclusive interface {
	// PutNew creates key, or returns ErrExists without touching what is there.
	PutNew(ctx context.Context, key string, r io.Reader, size int64) error
	// DeleteIf deletes key only if its version still equals version
	// (ErrChanged otherwise).
	DeleteIf(ctx context.Context, key, version string) error
}
