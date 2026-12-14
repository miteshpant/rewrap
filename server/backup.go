// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
)

// A backup is a gzip-compressed stream of JSON lines: a header, then for
// each table a line naming its columns followed by one line per row, then
// a closing line with the row counts and a SHA-256 of everything before
// it. It is the same for SQLite and PostgreSQL, so a backup of one can be
// restored into the other.
//
// It holds everything in the database (scans, jobs, agents, policies,
// settings, users, the audit log) except the findings index, which is
// rebuilt from the scans. It does not hold the audit key, which lives
// outside the database and also protects the secrets stored in it: back
// that key up separately, in your secret store.

// BackupFormat names the format in a backup's header.
const BackupFormat = "rewrap-backup"

type backupHeader struct {
	Format  string    `json:"format"`
	Version int       `json:"version"`
	Rewrap  string    `json:"rewrap,omitempty"`
	Created time.Time `json:"created"`
	Dialect string    `json:"dialect"`
}

type backupTable struct {
	Table   string   `json:"table"`
	Columns []string `json:"columns"`
}

type backupEnd struct {
	End    bool           `json:"end"`
	Rows   map[string]int `json:"rows"`
	SHA256 string         `json:"sha256"`
	// HMAC is an HMAC-SHA256 under the audit key of everything before the
	// closing line: only the key's holder can make a backup that restores.
	HMAC string `json:"hmac"`
}

// derived tables are rebuilt from others and left out of backups.
var derived = map[string]bool{"findings": true}

// BackupStats counts what a backup or restore holds.
type BackupStats struct {
	Rows map[string]int `json:"rows"`
}

// Total is the number of rows.
func (b BackupStats) Total() int {
	n := 0
	for _, v := range b.Rows {
		n += v
	}
	return n
}

// Backup writes a consistent copy of the database at dbPath to w while the
// server keeps running: one read transaction (a snapshot) on PostgreSQL,
// and on SQLite a read of the write-ahead log's snapshot that does not
// block writers. version is recorded in the header. key is the server's
// audit key (ReadAuditKey): it authenticates the backup, so a changed
// backup is refused at restore even if its checksum was recomputed.
func Backup(ctx context.Context, dbPath string, w io.Writer, version string, key []byte) (BackupStats, error) {
	if len(key) < 16 {
		return BackupStats{}, errors.New("backup: the audit key is needed to authenticate the backup")
	}
	var db *sql.DB
	var err error
	pg := IsPostgres(dbPath)
	if pg {
		db, err = sql.Open("pgx", dbPath)
	} else {
		// No _txlock=immediate here: a deferred read transaction sees a
		// snapshot without taking the write lock.
		db, err = sql.Open("sqlite", "file:"+dbPath+"?mode=ro&_pragma=busy_timeout(5000)")
	}
	if err != nil {
		return BackupStats{}, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	opts := &sql.TxOptions{ReadOnly: true}
	if pg {
		opts.Isolation = sql.LevelRepeatableRead
	}
	tx, err := db.BeginTx(ctx, opts)
	if err != nil {
		return BackupStats{}, fmt.Errorf("backup: %w", err)
	}
	defer tx.Rollback()
	tables, err := listTables(ctx, tx, pg)
	if err != nil {
		return BackupStats{}, err
	}
	if !contains(tables, "settings") || !contains(tables, "audit") {
		return BackupStats{}, errors.New("backup: this is not a Rewrap database")
	}

	gz := gzip.NewWriter(w)
	h := sha256.New()
	mac := hmac.New(sha256.New, key)
	bw := bufio.NewWriterSize(io.MultiWriter(gz, h, mac), 1<<20)
	line := func(v any) error {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		bw.Write(b)
		return bw.WriteByte('\n')
	}
	dialect := "sqlite"
	if pg {
		dialect = "postgres"
	}
	stats := BackupStats{Rows: map[string]int{}}
	if err := line(backupHeader{Format: BackupFormat, Version: 1, Rewrap: version, Created: time.Now().UTC(), Dialect: dialect}); err != nil {
		return stats, err
	}
	for _, t := range tables {
		if derived[t] {
			continue
		}
		rows, err := tx.QueryContext(ctx, `SELECT * FROM `+quoteIdent(t))
		if err != nil {
			return stats, fmt.Errorf("backup: %s: %w", t, err)
		}
		cols, err := rows.Columns()
		if err != nil {
			rows.Close()
			return stats, err
		}
		if err := line(backupTable{Table: t, Columns: cols}); err != nil {
			rows.Close()
			return stats, err
		}
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		n := 0
		for rows.Next() {
			if err := rows.Scan(ptrs...); err != nil {
				rows.Close()
				return stats, fmt.Errorf("backup: %s: %w", t, err)
			}
			out := make([]any, len(vals))
			for i, v := range vals {
				out[i] = encodeValue(v)
			}
			if err := line(out); err != nil {
				rows.Close()
				return stats, err
			}
			n++
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return stats, fmt.Errorf("backup: %s: %w", t, err)
		}
		stats.Rows[t] = n
	}
	if err := bw.Flush(); err != nil {
		return stats, err
	}
	end, _ := json.Marshal(backupEnd{End: true, Rows: stats.Rows, SHA256: hex.EncodeToString(h.Sum(nil)), HMAC: hex.EncodeToString(mac.Sum(nil))})
	gz.Write(append(end, '\n'))
	return stats, gz.Close()
}

// RestoreOptions tune Restore.
type RestoreOptions struct {
	// Force restores over a database that already has agents, scans,
	// jobs or audit entries, replacing them.
	Force bool
}

// Restore replaces the database's contents with a backup, in one
// transaction: if the backup is damaged, incomplete, not made with this
// server's audit key, or holds an audit log that does not verify, nothing
// changes. A restore is recorded in the audit log.
// The server must have been created with the same extensions as the one
// backed up, so every table exists. The findings index is rebuilt.
func (s *Server) Restore(ctx context.Context, r io.Reader, o RestoreOptions) (BackupStats, error) {
	stats := BackupStats{Rows: map[string]int{}}
	if !o.Force {
		for _, t := range []string{"agents", "scans", "jobs", "audit"} {
			var n int
			if err := s.db.QueryRow(`SELECT COUNT(*) FROM ` + t).Scan(&n); err != nil {
				return stats, err
			}
			if n > 0 {
				return stats, fmt.Errorf("restore: the database already holds %d %s rows; restore into a new database, or force it to replace them", n, t)
			}
		}
	}
	gz, err := gzip.NewReader(r)
	if err != nil {
		return stats, fmt.Errorf("restore: not a Rewrap backup: %w", err)
	}
	defer gz.Close()
	br := bufio.NewReaderSize(gz, 1<<20)
	sum := sha256.New()
	mac := hmac.New(sha256.New, s.auditKey)
	h := io.MultiWriter(sum, mac)
	next := func() ([]byte, error) {
		b, err := br.ReadBytes('\n')
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil, errors.New("restore: the backup is incomplete (it ends early)")
			}
			return nil, fmt.Errorf("restore: %w", err)
		}
		return b, nil
	}
	b, err := next()
	if err != nil {
		return stats, err
	}
	var hdr backupHeader
	if json.Unmarshal(b, &hdr) != nil || hdr.Format != BackupFormat {
		return stats, errors.New("restore: not a Rewrap backup")
	}
	if hdr.Version != 1 {
		return stats, fmt.Errorf("restore: backup format version %d is newer than this server reads; use a newer rewrap-server", hdr.Version)
	}
	h.Write(b)

	target, err := s.columns(ctx)
	if err != nil {
		return stats, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return stats, err
	}
	defer tx.Rollback()
	if s.db.pg {
		// No audit entry may be appended while the log is replaced.
		if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(7271651)`); err != nil {
			return stats, err
		}
	}
	for t := range target {
		if !derived[t] {
			if _, err := tx.Exec(`DELETE FROM ` + quoteIdent(t)); err != nil {
				return stats, fmt.Errorf("restore: clearing %s: %w", t, err)
			}
		}
	}
	var batch *insertBatch
	flush := func() error {
		if batch == nil {
			return nil
		}
		return batch.flush(tx)
	}
	var end backupEnd
	for {
		b, err := next()
		if err != nil {
			return stats, err
		}
		trimmed := strings.TrimSpace(string(b))
		switch {
		case strings.HasPrefix(trimmed, `{"end"`):
			if err := flush(); err != nil {
				return stats, err
			}
			if json.Unmarshal(b, &end) != nil || !end.End {
				return stats, errors.New("restore: the backup's closing line is damaged")
			}
		case strings.HasPrefix(trimmed, `{"table"`):
			h.Write(b)
			if err := flush(); err != nil {
				return stats, err
			}
			var bt backupTable
			if err := json.Unmarshal(b, &bt); err != nil {
				return stats, fmt.Errorf("restore: damaged table line: %w", err)
			}
			have, ok := target[bt.Table]
			if !ok {
				return stats, fmt.Errorf("restore: the backup has table %s, which this server does not: start it with the same extensions (REWRAP_EE_CONFIG) as the server that was backed up", bt.Table)
			}
			for _, c := range bt.Columns {
				if !have[c] {
					return stats, fmt.Errorf("restore: table %s has column %s in the backup but not here: restore with a rewrap-server at least as new as the one backed up (%s)", bt.Table, c, hdr.Rewrap)
				}
			}
			batch = &insertBatch{table: bt.Table, cols: bt.Columns, s: s}
			stats.Rows[bt.Table] = 0
		default:
			h.Write(b)
			if batch == nil {
				return stats, errors.New("restore: a row comes before any table")
			}
			row, err := decodeRow(b, len(batch.cols))
			if err != nil {
				return stats, fmt.Errorf("restore: %s: %w", batch.table, err)
			}
			batch.rows = append(batch.rows, row)
			stats.Rows[batch.table]++
			if len(batch.rows) >= batch.size() {
				if err := flush(); err != nil {
					return stats, err
				}
			}
		}
		if end.End {
			break
		}
	}
	if got := hex.EncodeToString(sum.Sum(nil)); got != end.SHA256 {
		return stats, errors.New("restore: the backup is damaged (its checksum does not match); nothing was restored")
	}
	if want, err := hex.DecodeString(end.HMAC); err != nil || !hmac.Equal(want, mac.Sum(nil)) {
		return stats, errors.New("restore: the backup was not made with this audit key, or was changed after it was made; nothing was restored (use --audit-key with the backed-up server's key)")
	}
	for t, n := range end.Rows {
		if stats.Rows[t] != n {
			return stats, fmt.Errorf("restore: table %s has %d rows, the backup says %d; nothing was restored", t, stats.Rows[t], n)
		}
	}
	// The findings index is rebuilt from each source's newest scan.
	if _, err := tx.Exec(`DELETE FROM findings`); err != nil {
		return stats, err
	}
	if _, err := tx.Exec(`UPDATE scans SET indexed = 1`); err != nil {
		return stats, err
	}
	if _, err := tx.Exec(`UPDATE scans SET indexed = 0 WHERE id IN (SELECT s.id FROM scans s WHERE ` + latestCond + `)`); err != nil {
		return stats, err
	}
	// The restored audit log must verify before anything is committed.
	if ok, bad, err := s.verifyAudit(tx); err != nil {
		return stats, fmt.Errorf("restore: checking the audit log: %w", err)
	} else if !ok {
		return stats, fmt.Errorf("restore: the backup's audit log does not verify (first bad entry %d); nothing was restored", bad)
	}
	if err := tx.Commit(); err != nil {
		return stats, fmt.Errorf("restore: %w", err)
	}
	s.Audit("rewrap-server", "backup.restore", "", fmt.Sprintf("restored %d rows from a backup made by %s at %s", stats.Total(), hdr.Rewrap, hdr.Created.Format(time.RFC3339)))
	s.setSetting("findings_index", "latest")
	if err := s.backfillFindings(); err != nil {
		return stats, fmt.Errorf("restore: rebuilding the findings index: %w", err)
	}
	return stats, nil
}

// insertBatch inserts rows a few hundred at a time.
type insertBatch struct {
	table string
	cols  []string
	rows  [][]any
	s     *Server
}

func (b *insertBatch) size() int { return max(1, 2000/max(1, len(b.cols))) }

func (b *insertBatch) flush(tx *Tx) error {
	if len(b.rows) == 0 {
		return nil
	}
	quoted := make([]string, len(b.cols))
	for i, c := range b.cols {
		quoted[i] = quoteIdent(c)
	}
	one := "(" + strings.TrimSuffix(strings.Repeat("?,", len(b.cols)), ",") + ")"
	q := `INSERT INTO ` + quoteIdent(b.table) + ` (` + strings.Join(quoted, ",") + `) VALUES ` +
		strings.TrimSuffix(strings.Repeat(one+",", len(b.rows)), ",")
	args := make([]any, 0, len(b.rows)*len(b.cols))
	for _, r := range b.rows {
		args = append(args, r...)
	}
	if _, err := tx.Exec(q, args...); err != nil {
		return fmt.Errorf("restore: %s: %w", b.table, err)
	}
	b.rows = b.rows[:0]
	return nil
}

// columns lists the tables of the database and their columns.
func (s *Server) columns(ctx context.Context) (map[string]map[string]bool, error) {
	tx, err := s.db.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	tables, err := listTables(ctx, tx, s.db.pg)
	if err != nil {
		return nil, err
	}
	out := map[string]map[string]bool{}
	for _, t := range tables {
		rows, err := tx.QueryContext(ctx, `SELECT * FROM `+quoteIdent(t)+` WHERE 1 = 0`)
		if err != nil {
			return nil, err
		}
		cols, err := rows.Columns()
		rows.Close()
		if err != nil {
			return nil, err
		}
		out[t] = map[string]bool{}
		for _, c := range cols {
			out[t][c] = true
		}
	}
	return out, nil
}

func listTables(ctx context.Context, tx *sql.Tx, pg bool) ([]string, error) {
	q := `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`
	if pg {
		q = `SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'`
	}
	rows, err := tx.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	sort.Strings(out)
	return out, rows.Err()
}

func quoteIdent(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// encodeValue turns a scanned column value into JSON: bytes are tagged so
// they are not mistaken for text.
func encodeValue(v any) any {
	switch x := v.(type) {
	case []byte:
		return map[string]string{"$b": base64.StdEncoding.EncodeToString(x)}
	case time.Time:
		return x.UTC().Format(time.RFC3339Nano)
	}
	return v
}

func decodeRow(line []byte, n int) ([]any, error) {
	dec := json.NewDecoder(strings.NewReader(string(line)))
	dec.UseNumber()
	var raw []any
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("damaged row: %w", err)
	}
	if len(raw) != n {
		return nil, fmt.Errorf("a row has %d values for %d columns", len(raw), n)
	}
	for i, v := range raw {
		switch x := v.(type) {
		case json.Number:
			if n, err := strconv.ParseInt(string(x), 10, 64); err == nil {
				raw[i] = n
			} else if f, err := x.Float64(); err == nil {
				raw[i] = f
			} else {
				return nil, fmt.Errorf("bad number %s", x)
			}
		case map[string]any:
			s, _ := x["$b"].(string)
			b, err := base64.StdEncoding.DecodeString(s)
			if err != nil {
				return nil, fmt.Errorf("bad bytes value")
			}
			raw[i] = b
		}
	}
	return raw, nil
}
