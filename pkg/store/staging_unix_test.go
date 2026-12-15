//go:build unix

package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// QA finding MIG-1: someone who can write the folder being migrated swaps
// the staging file for a link to another file while Rewrap works. Nothing
// may then be done to the link's target (no chmod, chown or xattrs: run as
// root that would be privilege escalation), and the item must fail, not
// report done.
func TestStagingSwapIsRefused(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	victim := filepath.Join(t.TempDir(), "victim")
	os.WriteFile(victim, []byte("root's secret"), 0o600)

	for _, name := range []string{"replace", "create"} {
		t.Run(name, func(t *testing.T) {
			target := filepath.Join(dir, name+".age")
			if name == "replace" {
				// The original: setuid and world-writable, as an attacker
				// would make their own file to have that mode copied.
				os.WriteFile(target, []byte("old"), 0o644)
				os.Chmod(target, 0o6777)
			}
			st, err := OpenFS(dir)
			if err != nil {
				t.Fatal(err)
			}
			swap := func(n string) {
				os.Remove(n)
				if err := os.Symlink(victim, n); err != nil {
					t.Fatal(err)
				}
			}
			staged, err := os.CreateTemp(dir, ".rewrap-*")
			if err != nil {
				t.Fatal(err)
			}
			staged.WriteString("new ciphertext")
			staged.Seek(0, 0)
			if name == "replace" {
				// migrate stages the file itself: swap it before PutIf.
				swap(staged.Name())
				defer os.Remove(staged.Name())
			} else {
				// PutNew stages its own copy: swap that one.
				testHookStaged = swap
				defer func() { testHookStaged = nil }()
			}

			if name == "replace" {
				fi, _ := os.Lstat(target)
				v, _ := fileVersion(fi)
				err = st.PutIf(ctx, filepath.Base(target), staged, 0, v)
			} else {
				err = st.PutNew(ctx, filepath.Base(target), staged, 0)
			}
			if !errors.Is(err, ErrStagingReplaced) {
				t.Fatalf("staging swap not refused: %v", err)
			}
			if fi, _ := os.Stat(victim); fi.Mode().Perm() != 0o600 || fi.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
				t.Fatalf("the link's target was changed: %v", fi.Mode())
			}
			if fi, err := os.Lstat(target); name == "replace" && (err != nil || !fi.Mode().IsRegular()) {
				t.Fatalf("the original is gone or replaced by a link: %v %v", fi, err)
			}
			if name == "create" {
				if _, err := os.Lstat(target); !os.IsNotExist(err) {
					t.Fatalf("a file or link was left at the new name: %v", err)
				}
			}
		})
	}
}
