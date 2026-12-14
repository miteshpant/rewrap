package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

// ErrReadOnly is returned when writing to a store that cannot be modified.
var ErrReadOnly = errors.New("store: read-only (database scans cannot rewrite values)")

// SQL samples text and binary columns of a database so detectors can find
// encrypted values, tokens and keys stored in tables. It is read-only.
//
//	sqlite:///var/lib/app.db
//	postgres://scanner@db:5432/app?sslmode=require   (password in PGPASSWORD or the URL)
//	mysql://scanner:pw@db:3306/app
//
// rewrap_sample=N (default 100) sets rows sampled per column.
type SQL struct {
	db      *sql.DB
	dialect string // sqlite, postgres, mysql
	display string // location without credentials
	sample  int

	mu    sync.Mutex
	cache map[string][]byte
}

// OpenSQL opens a database location.
func OpenSQL(ctx context.Context, location string) (*SQL, error) {
	u, err := url.Parse(location)
	if err != nil {
		// url.Parse's error quotes the whole location, password included,
		// and errors are logged and sent to the server.
		return nil, errors.New("store: the database location is not a valid URL")
	}
	s := &SQL{sample: 100, cache: map[string][]byte{}}
	q := u.Query()
	if v := q.Get("rewrap_sample"); v != "" {
		if s.sample, err = strconv.Atoi(v); err != nil || s.sample < 1 {
			return nil, fmt.Errorf("store: rewrap_sample must be a positive number")
		}
	}
	q.Del("rewrap_sample")
	u.RawQuery = q.Encode()
	s.display = redact(u.String())

	var driver, dsn string
	switch u.Scheme {
	case "sqlite":
		s.dialect, driver = "sqlite", "sqlite"
		dsn = "file:" + u.Path + "?mode=ro"
	case "postgres", "postgresql":
		s.dialect, driver, dsn = "postgres", "pgx", u.String()
	case "mysql":
		s.dialect, driver = "mysql", "mysql"
		cfg := mysql.NewConfig()
		cfg.User = u.User.Username()
		cfg.Passwd, _ = u.User.Password()
		cfg.Net, cfg.Addr, cfg.DBName = "tcp", u.Host, strings.TrimPrefix(u.Path, "/")
		if !strings.Contains(cfg.Addr, ":") {
			cfg.Addr += ":3306"
		}
		dsn = cfg.FormatDSN()
	default:
		return nil, fmt.Errorf("store: unsupported database %q", u.Scheme)
	}
	if s.db, err = sql.Open(driver, dsn); err != nil {
		return nil, err
	}
	if err := s.db.PingContext(ctx); err != nil {
		s.db.Close()
		return nil, fmt.Errorf("store: connect to %s: %w", s.display, err)
	}
	return s, nil
}

func redact(raw string) string { return Redact(raw) }

// Redact removes passwords from a location URL (user info and password-like
// query parameters) so it can be shown, logged or sent to a server.
func Redact(raw string) string {
	if !strings.Contains(raw, "://") {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "database"
	}
	if u.User != nil {
		u.User = url.User(u.User.Username())
	}
	q := u.Query()
	changed := false
	for k := range q {
		switch strings.ToLower(k) {
		case "password", "pass", "pwd", "sslpassword", "token", "secret":
			q.Del(k)
			changed = true
		}
	}
	if changed {
		u.RawQuery = q.Encode()
	}
	return u.String()
}

// IsDatabase reports whether a location is a database URL.
func IsDatabase(loc string) bool {
	for _, p := range []string{"sqlite://", "postgres://", "postgresql://", "mysql://"} {
		if strings.HasPrefix(loc, p) {
			return true
		}
	}
	return false
}

func (s *SQL) quote(id string) string {
	if s.dialect == "mysql" {
		return "`" + strings.ReplaceAll(id, "`", "``") + "`"
	}
	return `"` + strings.ReplaceAll(id, `"`, `""`) + `"`
}

type column struct{ table, name string }

func (s *SQL) columns(ctx context.Context) ([]column, error) {
	var out []column
	switch s.dialect {
	case "sqlite":
		rows, err := s.db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
		if err != nil {
			return nil, err
		}
		var tables []string
		for rows.Next() {
			var t string
			rows.Scan(&t)
			tables = append(tables, t)
		}
		rows.Close()
		for _, t := range tables {
			cr, err := s.db.QueryContext(ctx, `SELECT name, type FROM pragma_table_info(?)`, t)
			if err != nil {
				return nil, err
			}
			for cr.Next() {
				var n, typ string
				cr.Scan(&n, &typ)
				typ = strings.ToUpper(typ)
				if typ == "" || strings.Contains(typ, "TEXT") || strings.Contains(typ, "BLOB") || strings.Contains(typ, "CHAR") || strings.Contains(typ, "CLOB") {
					out = append(out, column{t, n})
				}
			}
			cr.Close()
		}
		return out, nil
	case "postgres":
		return s.infoSchema(ctx, `SELECT table_schema || '.' || table_name, column_name FROM information_schema.columns
			WHERE table_schema NOT IN ('pg_catalog', 'information_schema') AND data_type IN ('bytea', 'text', 'character varying', 'json', 'jsonb')
			ORDER BY 1, 2`)
	case "mysql":
		return s.infoSchema(ctx, `SELECT table_name, column_name FROM information_schema.columns
			WHERE table_schema = DATABASE() AND data_type IN ('blob','tinyblob','mediumblob','longblob','binary','varbinary','text','tinytext','mediumtext','longtext','varchar','char','json')
			ORDER BY 1, 2`)
	}
	return nil, nil
}

func (s *SQL) infoSchema(ctx context.Context, q string) ([]column, error) {
	rows, err := s.db.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []column
	for rows.Next() {
		var c column
		if err := rows.Scan(&c.table, &c.name); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *SQL) tableRef(t string) string {
	if s.dialect == "postgres" {
		if schema, name, ok := strings.Cut(t, "."); ok {
			return s.quote(schema) + "." + s.quote(name)
		}
	}
	return s.quote(t)
}

// URL implements Store.
func (s *SQL) URL(key string) string {
	if key == "" {
		return s.display
	}
	return s.display + "#" + key
}

// Walk samples up to rewrap_sample non-null values per text/binary column.
func (s *SQL) Walk(ctx context.Context, fn func(Object) error) error {
	cols, err := s.columns(ctx)
	if err != nil {
		return err
	}
	for _, c := range cols {
		q := fmt.Sprintf("SELECT %s FROM %s WHERE %s IS NOT NULL LIMIT %d", s.quote(c.name), s.tableRef(c.table), s.quote(c.name), s.sample)
		rows, err := s.db.QueryContext(ctx, q)
		if err != nil {
			continue // permissions or exotic types: skip the column
		}
		var objs []Object
		for i := 1; rows.Next(); i++ {
			var v []byte
			if err := rows.Scan(&v); err != nil {
				continue
			}
			key := fmt.Sprintf("%s/%s/row-%d", c.table, c.name, i)
			if len(v) > 256*1024 {
				v = v[:256*1024]
			}
			s.mu.Lock()
			s.cache[key] = v
			s.mu.Unlock()
			objs = append(objs, Object{Key: key, Size: int64(len(v))})
		}
		rows.Close()
		for _, o := range objs {
			if err := fn(o); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *SQL) value(key string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.cache[key]
	if !ok {
		return nil, fmt.Errorf("store: %s was not sampled", key)
	}
	return v, nil
}

// ReadHead implements Store.
func (s *SQL) ReadHead(_ context.Context, key string, n int) ([]byte, map[string]string, error) {
	v, err := s.value(key)
	if len(v) > n {
		v = v[:n]
	}
	return v, nil, err
}

// Open implements Store.
func (s *SQL) Open(_ context.Context, key string) (io.ReadCloser, error) {
	v, err := s.value(key)
	if err != nil {
		return nil, err
	}
	return io.NopCloser(strings.NewReader(string(v))), nil
}

// Put implements Store (not supported).
func (s *SQL) Put(context.Context, string, io.Reader, int64) error { return ErrReadOnly }

// Delete implements Store (not supported).
func (s *SQL) Delete(context.Context, string) error { return ErrReadOnly }

// Close closes the connection pool.
func (s *SQL) Close() error { return s.db.Close() }
