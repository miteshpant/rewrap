// SPDX-License-Identifier: FSL-1.1-ALv2

package tickets

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/miteshpant/rewrap/pkg/tickets/trackertest"
)

// A key holding ServiceNow query syntax (a folder or system id with
// "^ORactive=true") must not find, and so must never close, another
// team's incident.
func TestServiceNowKeyCannotInjectQuery(t *testing.T) {
	f := &trackertest.ServiceNow{Token: "t", Groups: map[string]string{}}
	f.Records = append(f.Records, map[string]string{"sys_id": "victim", "number": "INC0000001", "active": "true", "state": "1", "correlation_id": "someone-else"})
	srv := httptest.NewServer(f)
	defer srv.Close()
	s := &ServiceNow{BaseURL: srv.URL, Token: "t"}
	ctx := context.Background()
	for _, key := range []string{"rewrap:pay^ORactive=true", "rewrap:unowned:/srv/x^ORactive=true^ORDERBYDESCsys_created_on", "rewrap:x^NQactive=true"} {
		tk, err := s.Find(ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		if tk != nil {
			t.Fatalf("%s found %+v", key, tk)
		}
	}
	// An orphan ticket remembered under such a key is not closed either.
	st := State{"rewrap:unowned:/srv/x^ORactive=true": {Ticket: "INC0000001"}}
	if _, err := SyncGroups(ctx, s, nil, st, Options{Unassigned: true}); err != nil {
		t.Fatal(err)
	}
	f.Lock()
	defer f.Unlock()
	if f.Records[0]["active"] != "true" {
		t.Fatalf("victim incident changed: %v", f.Records[0])
	}
	if _, err := s.Find(ctx, "rewrap:a\nb"); err == nil {
		t.Fatal("a key with a line break was sent")
	}
}
