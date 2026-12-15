package store

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// QA MIG-11: only names Rewrap generates are staging files. A user's own
// ".rewrap-settings.rwp" is walked like any other file; a staging file left
// by an interrupted run is walked and marked, not hidden; one this process
// is writing is skipped.
func TestWalkStagingFiles(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{".rewrap-settings.rwp", ".rewrap-957788829", ".rewrap-out-12345", ".rewrap-del-77-a.zip", "plain.txt"} {
		os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600)
	}
	own, err := CreateTemp(dir, ".rewrap-*")
	if err != nil {
		t.Fatal(err)
	}
	defer Discard(own.Name())
	if fi, _ := own.Stat(); fi.Mode().Perm() != 0o600 {
		t.Fatalf("staging file mode %v, want 0600", fi.Mode().Perm())
	}
	st, err := OpenFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	st.Walk(context.Background(), func(o Object) error {
		s := o.Key
		if o.Leftover {
			s += " (leftover)"
		}
		got = append(got, s)
		return nil
	})
	sort.Strings(got)
	want := []string{".rewrap-957788829 (leftover)", ".rewrap-del-77-a.zip (leftover)", ".rewrap-out-12345 (leftover)", ".rewrap-settings.rwp", "plain.txt"}
	if len(got) != len(want) {
		t.Fatalf("walk = %q, want %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("walk = %q, want %q", got, want)
		}
	}
}

func TestIsStagingName(t *testing.T) {
	for n, want := range map[string]bool{
		".rewrap-123": true, ".rewrap-out-9": true, ".rewrap-cert-1": true, ".rewrap-backup-2": true,
		".rewrap-del-12-file.txt": true, ".rewrap-settings.rwp": false, ".rewrap-": false,
		".rewrap-12.zip": false, "rewrap-123": false, ".rewrap-out-x": false,
	} {
		if IsStagingName(n) != want {
			t.Errorf("IsStagingName(%q) = %v, want %v", n, !want, want)
		}
	}
}
