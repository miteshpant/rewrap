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
	excluded []string // directories the last Walk left out by name
}

// Excluded returns the directories (as keys) the last Walk left out
// because their name is in Excludes.
func (s *FS) Excluded() []string { return s.excluded }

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
	s.excluded = nil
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
						rel, _ := filepath.Rel(s.root, p)
						s.excluded = append(s.excluded, filepath.ToSlash(rel))
						return filepath.SkipDir
					}
				}
			}
			return nil
		}
		rel, _ := filepath.Rel(s.root, p)
		key := filepath.ToSlash(rel)
		if d.Type()&fs.ModeSymlink != 0 {
			return fn(Object{Key: key, Skip: "symbolic link: not followed (name the file it points to, to include it)"})
		}
		if !d.Type().IsRegular() {
			return fn(Object{Key: key, Skip: "not a regular file (FIFO, socket or device): not read"})
		}
		leftover := false
		if IsStagingName(d.Name()) {
			if ownStagingFile(p) {
				return nil // being written by this process right now
			}
			leftover = true
		}
		info, err := d.Info()
		if err != nil {
			return fn(Object{Key: key, Err: err})
		}
		return fn(Object{Key: key, Size: info.Size(), Leftover: leftover})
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
	orig, statErr := os.Lstat(p)
	if statErr == nil {
		if orig.Mode()&os.ModeSymlink != 0 {
			// Replacing a link would turn it into a file and leave its
			// target as it was.
			return fmt.Errorf("store: %s is a symbolic link: not replaced", p)
		}
		if _, err := fileVersion(orig); err == ErrHardLinked {
			return err
		}
	}
	var tmp *os.File
	if f, ok := r.(*os.File); ok && IsStagingName(filepath.Base(f.Name())) && sameDir(filepath.Dir(f.Name()), filepath.Dir(p)) {
		tmp = f // already staged next to the target: rename it into place
		if err := tmp.Sync(); err != nil {
			return err
		}
	} else {
		tmp, err = CreateTemp(filepath.Dir(p), ".rewrap-*")
		if err != nil {
			return err
		}
		defer Discard(tmp.Name())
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
		mode = orig.Mode() & (os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky)
		if err := copyOwner(orig, tmp); err != nil {
			return err
		}
		if err := copyXattrs(p, tmp); err != nil {
			return err
		}
	}
	// Through the descriptor: the name may have been swapped for a link.
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	staged, err := stillStaged(tmp)
	if err != nil {
		return err
	}
	if version != "" {
		if err := replaceIf(tmp.Name(), p, version, staged); err != nil {
			return err
		}
		return syncDir(filepath.Dir(p))
	}
	if err := os.Rename(tmp.Name(), p); err != nil {
		return err
	}
	if err := landed(p, staged); err != nil {
		return err
	}
	return syncDir(filepath.Dir(p))
}

// testHookStaged runs after a staging file is written, so tests can play
// someone who swaps it.
var testHookStaged func(name string)

// ErrStagingReplaced reports that a staging file's name no longer pointed
// at the file Rewrap wrote: someone who can write the folder replaced it.
var ErrStagingReplaced = errors.New("store: the staging file was replaced by someone else while it was written; nothing was changed")

// stillStaged checks that tmp's name still names the open file, and returns
// that file's identity for the checks after the rename.
func stillStaged(tmp *os.File) (os.FileInfo, error) {
	mine, err := tmp.Stat()
	if err != nil {
		return nil, err
	}
	at, err := os.Lstat(tmp.Name())
	if err != nil || !at.Mode().IsRegular() || !os.SameFile(mine, at) {
		return nil, ErrStagingReplaced
	}
	return mine, nil
}

// landed checks that the file now at p is the one Rewrap wrote.
func landed(p string, want os.FileInfo) error {
	at, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if !at.Mode().IsRegular() || !os.SameFile(want, at) {
		return ErrStagingReplaced
	}
	return nil
}

// replaceIfPortable checks the version, then renames: a concurrent
// writer's content wins unless it lands between the two.
func replaceIfPortable(tmp, p, version string, want os.FileInfo) error {
	cur, err := os.Lstat(p)
	if err != nil || !cur.Mode().IsRegular() {
		return ErrChanged
	}
	if v, err := fileVersion(cur); err != nil || v != version {
		return ErrChanged
	}
	if err := os.Rename(tmp, p); err != nil {
		return err
	}
	return landed(p, want)
}

// renameNoReplacePortable renames through a hard link, which fails if the
// target exists.
func renameNoReplacePortable(old, new string) error {
	if err := os.Link(old, new); err != nil {
		if errors.Is(err, os.ErrExist) {
			return ErrExists
		}
		return err
	}
	return os.Remove(old)
}

// PutNew implements Exclusive: the object is created only if absent.
func (s *FS) PutNew(_ context.Context, key string, r io.Reader, _ int64) error {
	return s.putNew(key, r, "")
}

// PutNewFrom implements Derived: the new file gets the read and write
// permissions of the file from (never more open, never executable, no
// setuid, setgid or sticky bit) and, when running as root, its owner and
// group, so the application that owns the original can manage the copy
// (QA MIG-12). Without root, the group is kept where the user may set it.
func (s *FS) PutNewFrom(_ context.Context, key string, r io.Reader, _ int64, from string) error {
	return s.putNew(key, r, from)
}

func (s *FS) putNew(key string, r io.Reader, from string) error {
	p, err := s.path(key)
	if err != nil {
		return err
	}
	var orig os.FileInfo
	if from != "" {
		fp, err := s.path(from)
		if err != nil {
			return err
		}
		// Not followed: a link put in the original's place supplies nothing.
		if fi, err := os.Lstat(fp); err == nil && fi.Mode().IsRegular() {
			orig = fi
		}
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	tmp, err := CreateTemp(filepath.Dir(p), ".rewrap-*")
	if err != nil {
		return err
	}
	defer Discard(tmp.Name())
	defer tmp.Close()
	if _, err := io.Copy(tmp, r); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if testHookStaged != nil {
		testHookStaged(tmp.Name())
	}
	mode := os.FileMode(0o644)
	if orig != nil {
		mode = orig.Mode().Perm() &^ 0o111
		if err := copyOwnerNew(orig, tmp); err != nil {
			return err
		}
	}
	// Through the descriptor: the name may have been swapped for a link.
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	staged, err := stillStaged(tmp)
	if err != nil {
		return err
	}
	if err := renameNoReplace(tmp.Name(), p); err != nil {
		return err
	}
	if err := landed(p, staged); err != nil {
		// What landed is someone else's object (a link, most likely): take
		// it away again, without following it.
		os.Remove(p)
		return err
	}
	return syncDir(filepath.Dir(p))
}

// DeleteIf implements Exclusive: the file is moved aside atomically and
// deleted only if it is the version given; otherwise it is put back.
func (s *FS) DeleteIf(_ context.Context, key, version string) error {
	p, err := s.path(key)
	if err != nil {
		return err
	}
	aside := filepath.Join(filepath.Dir(p), fmt.Sprintf(".rewrap-del-%d-%s", os.Getpid(), filepath.Base(p)))
	ownStaging.Store(cleanAbs(aside), struct{}{})
	defer Forget(aside)
	if err := os.Rename(p, aside); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrChanged
		}
		return err
	}
	if fi, err := os.Lstat(aside); err == nil && fi.Mode().IsRegular() {
		if v, err := fileVersion(fi); err == nil && v == version {
			if err := os.Remove(aside); err != nil {
				return err
			}
			return syncDir(filepath.Dir(p))
		}
	}
	if err := renameNoReplace(aside, p); err != nil {
		return fmt.Errorf("store: %s changed while being deleted and a new file took its place; the changed version is at %s", p, aside)
	}
	return ErrChanged
}

// Delete implements Store.
func (s *FS) Delete(_ context.Context, key string) error {
	p, err := s.path(key)
	if err != nil {
		return err
	}
	return os.Remove(p)
}
