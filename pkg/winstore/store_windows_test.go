//go:build windows

package winstore

import "testing"

func TestReadStoreWindows(t *testing.T) {
	if _, err := ReadStore(`CurrentUser\My`); err != nil {
		t.Fatal(err)
	}
	es, err := ReadStore(`LocalMachine\Root`)
	if err != nil || len(es) == 0 {
		t.Fatalf("machine root store: %d entries, %v", len(es), err)
	}
	for _, e := range es {
		if e.Store != `LocalMachine\Root` || len(e.DER) == 0 {
			t.Fatalf("entry %+v", e)
		}
	}
	if _, err := ReadStore(`CurrentUser\NoSuchStore` + "x9"); err == nil {
		t.Fatal("a store that does not exist was opened")
	}
}
