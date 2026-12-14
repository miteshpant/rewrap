// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"

	"github.com/miteshpant/rewrap"
	"github.com/miteshpant/rewrap/server"
)

// backupCmd writes a backup of a running server's database.
func backupCmd(args []string) error {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	db := fs.String("db", env("REWRAP_DB", "rewrap.db"), "SQLite database file, or a postgres:// URL")
	out := fs.String("o", "", "write the backup to this file (- for standard output)")
	auditKey := fs.String("audit-key", os.Getenv("REWRAP_AUDIT_KEY_FILE"), "the server's audit key, which authenticates the backup (default: <db>.audit-key)")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `Usage: rewrap-server backup --db DB -o FILE

Writes a consistent copy of the database while the server keeps running.
The backup is authenticated with the audit key (--audit-key, or
<db>.audit-key) but does not hold it. The key also protects secrets stored
in the database: back it up separately, in your secret store.

`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		fs.Usage()
		return errors.New("-o is required")
	}
	key, err := server.ReadAuditKey(*auditKey, *db)
	if err != nil {
		return fmt.Errorf("%w: the backup is authenticated with the server's audit key; pass --audit-key", err)
	}
	var w io.Writer = os.Stdout
	var tmp *os.File
	if *out != "-" {
		var err error
		tmp, err = os.CreateTemp(filepath.Dir(*out), ".rewrap-backup-*")
		if err != nil {
			return err
		}
		defer os.Remove(tmp.Name())
		w = tmp
	}
	st, err := server.Backup(context.Background(), *db, w, rewrap.Version, key)
	if err != nil {
		return err
	}
	if tmp != nil {
		if err := tmp.Sync(); err != nil {
			return err
		}
		if err := tmp.Close(); err != nil {
			return err
		}
		if err := os.Chmod(tmp.Name(), 0o600); err != nil {
			return err
		}
		if err := os.Rename(tmp.Name(), *out); err != nil {
			return err
		}
	}
	fmt.Fprintf(os.Stderr, "Backed up %d rows: %s\n", st.Total(), rowSummary(st))
	return nil
}

// restoreCmd restores a backup into a new database.
func restoreCmd(args []string) error {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	db := fs.String("db", env("REWRAP_DB", "rewrap.db"), "the database to restore into: a new SQLite file, or an empty PostgreSQL database")
	auditKey := fs.String("audit-key", os.Getenv("REWRAP_AUDIT_KEY_FILE"), "the audit key of the server that was backed up (default: <db>.audit-key)")
	in := fs.String("i", "", "the backup file (- for standard input)")
	force := fs.Bool("force", false, "replace a database that already holds data")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `Usage: rewrap-server restore --db DB --audit-key KEY -i FILE

Restores a backup into a new database, in one transaction: a damaged or
incomplete backup changes nothing. Use the backed-up server's audit key, so
the audit log verifies and stored secrets can be read. Set REWRAP_EE_CONFIG
as for the server, so the same features' tables exist. The backup may come
from SQLite or PostgreSQL, whichever the target is.

`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *in == "" {
		fs.Usage()
		return errors.New("-i is required")
	}
	var r io.Reader = os.Stdin
	if *in != "-" {
		f, err := os.Open(*in)
		if err != nil {
			return err
		}
		defer f.Close()
		r = f
	}
	s, err := server.New(server.Config{DBPath: *db, AuditKeyFile: *auditKey, AdminToken: os.Getenv("REWRAP_ADMIN_TOKEN"),
		Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		return err
	}
	defer s.Close()
	if err := loadExtensions(s); err != nil {
		return err
	}
	st, err := s.Restore(context.Background(), r, server.RestoreOptions{Force: *force})
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Restored %d rows: %s\n", st.Total(), rowSummary(st))
	ok, bad, err := s.VerifyAudit()
	if err != nil {
		return fmt.Errorf("checking the audit log: %w", err)
	}
	if !ok {
		return fmt.Errorf("the restored audit log does not verify (first bad entry %d): was --audit-key the backed-up server's key? Without it, the audit log cannot be verified and stored secrets cannot be read", bad)
	}
	fmt.Fprintln(os.Stderr, "Audit log verified. Start rewrap-server with this database and audit key.")
	return nil
}

func rowSummary(st server.BackupStats) string {
	keys := make([]string, 0, len(st.Rows))
	for k := range st.Rows {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := ""
	for i, k := range keys {
		if i > 0 {
			out += ", "
		}
		out += fmt.Sprintf("%s %d", k, st.Rows[k])
	}
	return out
}
