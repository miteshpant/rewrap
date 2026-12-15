package store

import (
	"os"
	"path/filepath"
	"regexp"
	"sync"
)

// Staging files are the hidden files Rewrap writes next to a target before
// renaming them into place (".rewrap-123456789"), the output of "rewrap
// decrypt -o" before it is complete (".rewrap-out-…"), a file moved aside
// while it is deleted (".rewrap-del-<pid>-<name>"), and the staging files
// of "cert renew" and server backups. They are created private (0600).
//
// The ones this process is writing are skipped when walking a tree. Any
// other is a leftover of an interrupted run (or of one still running in
// another process): it may hold a full copy of a weakly encrypted original
// or plaintext, so it is never hidden. Scans read it like any other file and
// migrations report it (QA MIG-11). Only names Rewrap generates match: a
// user's own ".rewrap-settings.rwp" is an ordinary file.
var stagingName = regexp.MustCompile(`^\.rewrap-(?:(?:out|cert|backup)-)?[0-9]+$|^\.rewrap-del-[0-9]+-.+$`)

// IsStagingName reports whether a file name is one Rewrap generates for a
// staging file.
func IsStagingName(name string) bool {
	return stagingName.MatchString(name)
}

// LeftoverReason explains, in reports, a staging file no part of this
// process is writing.
const LeftoverReason = "a staging file left by an interrupted Rewrap run (or written by one running now): it may hold a full copy of the original, still weakly encrypted, or plaintext; check it and delete it"

var ownStaging sync.Map // cleaned absolute path -> struct{}

// CreateTemp creates a private staging file in dir, like os.CreateTemp,
// and remembers it as this process's own so walks skip it. pattern must
// produce a name IsStagingName accepts (".rewrap-*", ".rewrap-out-*", ...).
// Call Discard (or Forget after renaming it) when done.
func CreateTemp(dir, pattern string) (*os.File, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return nil, err
	}
	ownStaging.Store(cleanAbs(f.Name()), struct{}{})
	return f, nil
}

// Forget stops treating name as this process's staging file (after it was
// renamed into place or removed).
func Forget(name string) {
	ownStaging.Delete(cleanAbs(name))
}

// Discard removes a staging file and forgets it.
func Discard(name string) {
	os.Remove(name)
	Forget(name)
}

// ownStagingFile reports whether p is a staging file this process is
// writing.
func ownStagingFile(p string) bool {
	_, ok := ownStaging.Load(cleanAbs(p))
	return ok
}

func cleanAbs(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return filepath.Clean(p)
}
