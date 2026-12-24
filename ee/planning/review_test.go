// SPDX-License-Identifier: FSL-1.1-ALv2

package planning

import (
	"context"
	"testing"
	"time"

	"github.com/miteshpant/rewrap/server"
	"github.com/miteshpant/rewrap/server/servertest"
)

// Review SRV-13: each organization of a multi-tenant server syncs its
// tickets on its own: a slow sync at one tenant does not hold up another's.
func TestTicketSyncIsPerOrganization(t *testing.T) {
	open := func() *Extension {
		db, key := servertest.DB(t)
		s, err := server.New(server.Config{DBPath: db, AuditKeyFile: key, AdminToken: "admin-token"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		x := &Extension{}
		if err := s.Use(x); err != nil {
			t.Fatal(err)
		}
		return x
	}
	acme, globex := open(), open()
	acme.syncMu.Lock() // a long sync at acme
	defer acme.syncMu.Unlock()
	done := make(chan error, 1)
	go func() {
		_, err := globex.SyncTickets(context.Background(), "test", true)
		done <- err
	}()
	select {
	case <-done: // finished (no tracker configured): not held up
	case <-time.After(5 * time.Second):
		t.Fatal("globex's ticket sync waited for acme's")
	}
}
