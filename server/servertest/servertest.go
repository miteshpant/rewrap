// Package servertest gives tests a fresh control plane database: a SQLite
// file by default, or a new PostgreSQL database when REWRAP_TEST_POSTGRES
// holds an administrator URL (postgres://user@host:port/postgres), so the
// same tests run against both.
package servertest

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"
)

// DB returns a database location for server.Config.DBPath and an audit key
// file for server.Config.AuditKeyFile.
func DB(t testing.TB) (dbPath, auditKeyFile string) {
	t.Helper()
	dir := t.TempDir()
	admin := os.Getenv("REWRAP_TEST_POSTGRES")
	if admin == "" {
		return filepath.Join(dir, "rewrap.db"), ""
	}
	b := make([]byte, 6)
	rand.Read(b)
	name := "rewrap_t_" + hex.EncodeToString(b)
	db, err := sql.Open("pgx", admin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE DATABASE ` + name); err != nil {
		db.Close()
		t.Fatalf("create test database: %v", err)
	}
	t.Cleanup(func() {
		db.Exec(`DROP DATABASE IF EXISTS ` + name + ` WITH (FORCE)`)
		db.Close()
	})
	u, err := url.Parse(admin)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	return u.String(), filepath.Join(dir, "audit-key")
}
