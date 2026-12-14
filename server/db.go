package server

import (
	"context"
	"database/sql"
	"strconv"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // PostgreSQL
	_ "modernc.org/sqlite"
)

// DB is the control plane database: SQLite (a file path) or PostgreSQL (a
// postgres:// URL). Queries are written with ? placeholders and portable
// SQL; for PostgreSQL the placeholders are rewritten to $1, $2, ... and
// boolean arguments are stored as 0/1 like in SQLite.
type DB struct {
	*sql.DB
	pg bool
}

// IsPostgres reports whether a DBPath names a PostgreSQL database.
func IsPostgres(path string) bool {
	return strings.HasPrefix(path, "postgres://") || strings.HasPrefix(path, "postgresql://")
}

func openDB(path string) (*DB, error) {
	if IsPostgres(path) {
		db, err := sql.Open("pgx", path)
		if err != nil {
			return nil, err
		}
		db.SetMaxOpenConns(16)
		return &DB{DB: db, pg: true}, db.Ping()
	}
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_txlock=immediate")
	if err != nil {
		return nil, err
	}
	// SQLite: one writer. Transactions take the write lock when they start
	// (_txlock=immediate), so a second process waits on busy_timeout
	// instead of failing when it upgrades a read lock.
	db.SetMaxOpenConns(1)
	return &DB{DB: db}, nil
}

// Postgres reports whether the database is PostgreSQL.
func (d *DB) Postgres() bool { return d.pg }

// rebind rewrites ? placeholders outside string literals to $n.
func (d *DB) rebind(q string) string {
	if !d.pg || !strings.Contains(q, "?") {
		return q
	}
	var b strings.Builder
	n, quoted := 0, false
	for i := 0; i < len(q); i++ {
		c := q[i]
		switch {
		case c == '\'':
			quoted = !quoted
		case c == '?' && !quoted:
			n++
			b.WriteString("$" + strconv.Itoa(n))
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func (d *DB) args(a []any) []any {
	if !d.pg {
		return a
	}
	for i, v := range a {
		if b, ok := v.(bool); ok {
			if b {
				a[i] = 1
			} else {
				a[i] = 0
			}
		}
	}
	return a
}

func (d *DB) Exec(q string, a ...any) (sql.Result, error) {
	return d.DB.Exec(d.rebind(q), d.args(a)...)
}
func (d *DB) Query(q string, a ...any) (*sql.Rows, error) {
	return d.DB.Query(d.rebind(q), d.args(a)...)
}
func (d *DB) QueryRow(q string, a ...any) *sql.Row { return d.DB.QueryRow(d.rebind(q), d.args(a)...) }

// Begin starts a transaction whose statements are rewritten the same way.
func (d *DB) Begin() (*Tx, error) {
	tx, err := d.DB.Begin()
	return &Tx{Tx: tx, db: d}, err
}

// Tx is a transaction on DB.
type Tx struct {
	*sql.Tx
	db *DB
}

func (t *Tx) Exec(q string, a ...any) (sql.Result, error) {
	return t.Tx.Exec(t.db.rebind(q), t.db.args(a)...)
}
func (t *Tx) Query(q string, a ...any) (*sql.Rows, error) {
	return t.Tx.Query(t.db.rebind(q), t.db.args(a)...)
}
func (t *Tx) QueryRow(q string, a ...any) *sql.Row {
	return t.Tx.QueryRow(t.db.rebind(q), t.db.args(a)...)
}
func (t *Tx) Prepare(q string) (*sql.Stmt, error) { return t.Tx.Prepare(t.db.rebind(q)) }

// ddl adapts a schema statement to the dialect: auto-increment keys, and
// ADD COLUMN made idempotent.
func (d *DB) ddl(q string) string {
	if !d.pg {
		return q
	}
	q = strings.ReplaceAll(q, "INTEGER PRIMARY KEY AUTOINCREMENT", "BIGINT PRIMARY KEY")
	return strings.ReplaceAll(q, "ADD COLUMN ", "ADD COLUMN IF NOT EXISTS ")
}

// ExecSchema runs schema statements (separated by semicolons), adapted to
// the dialect. Extensions use it for their own tables.
func (d *DB) ExecSchema(schema string) error {
	return d.WithSchemaLock(func(exec func(string) error) error {
		for _, st := range strings.Split(schema, ";") {
			if strings.TrimSpace(st) == "" {
				continue
			}
			if err := exec(d.ddl(st)); err != nil {
				return err
			}
		}
		return nil
	})
}

// schemaLock is the PostgreSQL advisory lock that serializes schema
// changes: servers starting together on one database would otherwise
// deadlock creating the same tables and indexes.
const schemaLock = 7271652

// WithSchemaLock runs f with schema changes serialized across every server
// sharing the database. exec runs a statement on the locked connection.
// With SQLite there is one writer already.
func (d *DB) WithSchemaLock(f func(exec func(string) error) error) error {
	if !d.pg {
		return f(func(q string) error { _, err := d.DB.Exec(q); return err })
	}
	ctx := context.Background()
	conn, err := d.DB.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	// Poll rather than block in pg_advisory_lock: a session blocked in a
	// statement holds a snapshot, and CREATE INDEX CONCURRENTLY, run under
	// this lock, waits for every such statement to end, which would never
	// happen.
	for delay := 10 * time.Millisecond; ; delay = min(2*delay, time.Second) {
		var got bool
		if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock($1)`, schemaLock).Scan(&got); err != nil {
			return err
		}
		if got {
			break
		}
		time.Sleep(delay)
	}
	defer conn.ExecContext(ctx, `SELECT pg_advisory_unlock($1)`, schemaLock)
	return f(func(q string) error { _, err := conn.ExecContext(ctx, q); return err })
}
