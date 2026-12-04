package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func TestSQLiteStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, ssn_enc BLOB, age INTEGER)`,
		`INSERT INTO users(name, ssn_enc, age) VALUES ('alice', X'52575001AABB', 30), ('bob', NULL, 40), ('carol', X'52575001CCDD', 50)`,
		`CREATE TABLE "odd name" ("weird col" TEXT)`,
		`INSERT INTO "odd name" VALUES ('-----BEGIN PGP MESSAGE-----')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()

	st, err := Open(context.Background(), "sqlite://"+path+"?rewrap_sample=10")
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	if err := st.Walk(context.Background(), func(o Object) error { keys = append(keys, o.Key); return nil }); err != nil {
		t.Fatal(err)
	}
	sort.Strings(keys)
	joined := strings.Join(keys, ",")
	// Text and blob columns are sampled, integers are not; NULLs are skipped.
	for _, want := range []string{"users/ssn_enc/row-1", "users/ssn_enc/row-2", "users/name/row-1", "odd name/weird col/row-1"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %s in %v", want, keys)
		}
	}
	if strings.Contains(joined, "/age/") || strings.Contains(joined, "users/ssn_enc/row-3") {
		t.Errorf("unexpected keys %v", keys)
	}
	head, _, err := st.ReadHead(context.Background(), "users/ssn_enc/row-1", 3)
	if err != nil || string(head) != "RWP" {
		t.Fatalf("ReadHead %q %v", head, err)
	}
	if err := st.Put(context.Background(), "users/ssn_enc/row-1", strings.NewReader("x"), 1); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("Put on a database: %v", err)
	}
	if u := st.URL("users/ssn_enc/row-1"); !strings.HasPrefix(u, "sqlite://") || !strings.HasSuffix(u, "#users/ssn_enc/row-1") {
		t.Fatalf("URL %q", u)
	}
}

func TestDatabaseURLHidesPasswords(t *testing.T) {
	st := &SQL{dialect: "postgres", display: redact("postgres://scanner:s3cret@db.internal:5432/app?sslmode=require")}
	if u := st.URL("t/c/row-1"); strings.Contains(u, "s3cret") || !strings.Contains(u, "db.internal") {
		t.Fatalf("URL leaks or drops data: %q", u)
	}
}

// Integration tests against real servers run when DSNs are provided (CI
// starts Postgres and MySQL service containers).
func TestPostgresStore(t *testing.T) { dbIntegration(t, os.Getenv("REWRAP_TEST_POSTGRES")) }
func TestMySQLStore(t *testing.T)    { dbIntegration(t, os.Getenv("REWRAP_TEST_MYSQL")) }

func dbIntegration(t *testing.T, dsn string) {
	if dsn == "" {
		t.Skip("set REWRAP_TEST_POSTGRES / REWRAP_TEST_MYSQL to run")
	}
	st, err := Open(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	s := st.(*SQL)
	db := s.db
	q := s.quote
	db.Exec(`DROP TABLE IF EXISTS rewrap_it`)
	blob := "BYTEA"
	if s.dialect == "mysql" {
		blob = "BLOB"
	}
	if _, err := db.Exec(`CREATE TABLE rewrap_it (` + q("secret") + ` ` + blob + `, ` + q("note") + ` TEXT)`); err != nil {
		t.Fatal(err)
	}
	defer db.Exec(`DROP TABLE rewrap_it`)
	ph := "$1, $2"
	if s.dialect == "mysql" {
		ph = "?, ?"
	}
	if _, err := db.Exec(`INSERT INTO rewrap_it VALUES (`+ph+`)`, []byte("RWP\x01xyz"), "hello"); err != nil {
		t.Fatal(err)
	}
	var keys []string
	st.Walk(context.Background(), func(o Object) error { keys = append(keys, o.Key); return nil })
	if !strings.Contains(strings.Join(keys, ","), "rewrap_it/secret/row-1") {
		t.Fatalf("keys %v", keys)
	}
}
