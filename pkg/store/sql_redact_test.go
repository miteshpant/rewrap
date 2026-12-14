package store

import (
	"context"
	"strings"
	"testing"
)

// A malformed database location's error must not repeat its password.
func TestOpenSQLErrorHidesPassword(t *testing.T) {
	_, err := OpenSQL(context.Background(), "postgres://u:s3cret-pass@db host:5432/x")
	if err == nil {
		t.Fatal("malformed URL accepted")
	}
	if strings.Contains(err.Error(), "s3cret-pass") {
		t.Fatalf("error leaks the password: %v", err)
	}
}
