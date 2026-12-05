package store

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// DefaultExcludes are directory names skipped when walking a filesystem.
var DefaultExcludes = []string{".git", "node_modules", ".hg", ".svn", "__pycache__", ".venv", "vendor"}

// FS is a local directory (or a single file).
type FS struct {
	root     string // the real directory: every read and write happens here
	shown    string // the directory as the user named it, for reported locations
	single   string // set when the location is a single file
	Excludes []string
}

// OpenFS opens a directory or a single file.
func OpenFS(path string) (*FS, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	// Work on the real path: replacing a file reached through a symlink
	// must update the target, not turn the link into a regular file. Report
	// locations under the path the user gave, so plans and allowlists
	// written with it still match (on macOS, /var is a link to /private/var).
	given := abs
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		abs = real
	}
	st, err := os.Stat(abs)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		// A single file: show its directory as given only when the file
		// itself is not a link (its real name is what we report).
		shown := filepath.Dir(abs)
		if real, err := filepath.EvalSymlinks(filepath.Dir(given)); err == nil && real == filepath.Dir(abs) {
			shown = filepath.Dir(given)
		}
		return &FS{root: filepath.Dir(abs), shown: shown, single: filepath.Base(abs), Excludes: DefaultExcludes}, nil
	}
	return &FS{root: abs, shown: given, Excludes: DefaultExcludes}, nil
}

func (s *FS) path(key string) (string, error) {
	clean := filepath.Clean(filepath.FromSlash(key))
	if filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("store: key %q escapes the root", key)
	}
	return filepath.Join(s.root, clean), nil
}

// URL implements Store.
func (s *FS) URL(key string) string {
	base := s.shown
	if base == "" {
		base = s.root
	}
	return filepath.Join(base, filepath.FromSlash(key))
}

// Walk implements Store. Symlinks are not followed.
func (s *FS) Walk(ctx context.Context, fn func(Object) error) error {
	if s.single != "" {
		st, err := os.Stat(filepath.Join(s.root, s.single))
		if err != nil {
			return err
		}
		if !st.Mode().IsRegular() {
			return fn(Object{Key: s.single, Err: ErrNotRegular})
		}
		return fn(Object{Key: s.single, Size: st.Size()})
	}
	return filepath.WalkDir(s.root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return s.walkError(p, d, err, fn)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.IsDir() {
			if p != s.root {
				for _, ex := range s.Excludes {
					if d.Name() == ex {
						return filepath.SkipDir
					}
				}
			}
			return nil
		}
		if !d.Type().IsRegular() || strings.HasPrefix(d.Name(), ".rewrap-") {
			return nil // special files, and migration's own staging files
		}
		info, err := d.Info()
		if err != nil {
			rel, _ := filepath.Rel(s.root, p)
			return fn(Object{Key: filepath.ToSlash(rel), Err: err})
		}
		rel, _ := filepath.Rel(s.root, p)
		return fn(Object{Key: filepath.ToSlash(rel), Size: info.Size()})
	})
}

// walkError handles an entry WalkDir could not read: fatal for the root,
// otherwise reported to fn as an object with Err set, so the gap counts.
func (s *FS) walkError(p string, d fs.DirEntry, err error, fn func(Object) error) error {
	if p == s.root {
		return err
	}
	rel, _ := filepath.Rel(s.root, p)
	if ferr := fn(Object{Key: filepath.ToSlash(rel), Err: err}); ferr != nil {
		return ferr
	}
	if d != nil && d.IsDir() {
		return filepath.SkipDir
	}
	return nil
}

// ErrNotRegular is returned for FIFOs, devices, sockets and directories:
// reading them can block forever or never end.
var ErrNotRegular = errors.New("store: not a regular file")

// OpenRegular opens a regular file for reading without ever blocking on a
// FIFO or reading a device.
func OpenRegular(p string) (*os.File, error) {
	f, err := os.OpenFile(p, openFlags, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !st.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("%w: %s", ErrNotRegular, p)
	}
	return f, nil
}

// ReadHead implements Store.
func (s *FS) ReadHead(_ context.Context, key string, n int) ([]byte, map[string]string, error) {
	p, err := s.path(key)
	if err != nil {
		return nil, nil, err
	}
	f, err := OpenRegular(p)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() < int64(n) {
		n = int(st.Size()) // small files: no 256 KiB buffer per object
	}
	buf := make([]byte, n)
	m, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, nil, err
	}
	return buf[:m], nil, nil
}

// Open implements Store.
func (s *FS) Open(_ context.Context, key string) (io.ReadCloser, error) {
	p, err := s.path(key)
	if err != nil {
		return nil, err
	}
	return OpenRegular(p)
}

// Put implements Store: it writes a temporary file and renames it over the
// target, so readers never see a partial object. The replacement keeps the
// original's mode, owner, group and extended attributes, and the rename is
// made durable.
func (s *FS) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	return s.PutIf(ctx, key, r, size, "")
}

// Version implements Versioned.
func (s *FS) Version(_ context.Context, key string) (string, error) {
	p, err := s.path(key)
	if err != nil {
		return "", err
	}
	fi, err := os.Stat(p)
	if err != nil {
		return "", err
	}
	return fileVersion(fi)
}

// TempDir implements Stager: candidate files are staged next to their
// target, so replacing is a rename on the same filesystem instead of a second
// full copy (and $TMPDIR, often RAM-backed, is not filled with large files).
func (s *FS) TempDir(key string) string {
	p, err := s.path(key)
	if err != nil {
		return ""
	}
	return filepath.Dir(p)
}

// PutIf implements Versioned. An empty version replaces unconditionally.
func (s *FS) PutIf(_ context.Context, key string, r io.Reader, _ int64, version string) error {
	p, err := s.path(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	orig, statErr := os.Stat(p)
	if statErr == nil {
		if _, err := fileVersion(orig); err == ErrHardLinked {
			return err
		}
	}
	var tmp *os.File
	if f, ok := r.(*os.File); ok && filepath.Dir(f.Name()) == filepath.Dir(p) && strings.HasPrefix(filepath.Base(f.Name()), ".rewrap-") {
		tmp = f // already staged next to the target: rename it into place
		if err := tmp.Sync(); err != nil {
			return err
		}
	} else {
		tmp, err = os.CreateTemp(filepath.Dir(p), ".rewrap-*")
		if err != nil {
			return err
		}
		defer os.Remove(tmp.Name())
		defer tmp.Close()
		if _, err := io.Copy(tmp, r); err != nil {
			return err
		}
		if err := tmp.Sync(); err != nil {
			return err
		}
	}
	mode := os.FileMode(0o644)
	if statErr == nil {
		mode = orig.Mode().Perm()
		if err := copyOwner(orig, tmp.Name()); err != nil {
			return err
		}
		if err := copyXattrs(p, tmp.Name()); err != nil {
			return err
		}
	}
	if err := os.Chmod(tmp.Name(), mode); err != nil {
		return err
	}
	if version != "" {
		// Last check before the rename: a concurrent writer's content wins.
		cur, err := os.Stat(p)
		if err != nil {
			return ErrChanged
		}
		if v, err := fileVersion(cur); err != nil || v != version {
			return ErrChanged
		}
	}
	if err := os.Rename(tmp.Name(), p); err != nil {
		return err
	}
	return syncDir(filepath.Dir(p))
}

// Delete implements Store.
func (s *FS) Delete(_ context.Context, key string) error {
	p, err := s.path(key)
	if err != nil {
		return err
	}
	return os.Remove(p)
}
