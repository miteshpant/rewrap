package cloudauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// The metadata endpoint is link-local: a token request must never go
// through an HTTP proxy (which would see the token, or answer with its own
// machine's identity) and must not follow redirects.
func TestMetadataClientUsesNoProxyAndNoRedirects(t *testing.T) {
	tr, ok := metadataClient.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Fatal("metadata requests may go through a proxy")
	}
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("redirect followed with headers %v", r.Header)
		w.Write([]byte(`{"access_token":"stolen","expires_in":3600}`))
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusFound)
	}))
	defer srv.Close()
	if tok, err := MetadataToken(context.Background(), srv.URL+"/redirect", map[string]string{"Metadata": "true"}); err == nil {
		t.Fatalf("redirect accepted: %q", tok)
	}
}

// An endpoint that never answers gives up after the timeout, and while it
// hangs, tokens from other endpoints are not held up behind it.
func TestMetadataTimeoutAndNoGlobalLock(t *testing.T) {
	old := metadataTimeout
	metadataTimeout = 300 * time.Millisecond
	defer func() { metadataTimeout = old }()
	stall := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	defer stall.Close()
	fast := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"access_token":"fast-token","expires_in":"3600"}`))
	}))
	defer fast.Close()

	errc := make(chan error, 1)
	start := time.Now()
	go func() {
		_, err := MetadataToken(context.Background(), stall.URL+"/stall", nil)
		errc <- err
	}()
	time.Sleep(50 * time.Millisecond) // the stalled fetch holds its lock
	tok, err := MetadataToken(context.Background(), fast.URL+"/fast", nil)
	if err != nil || tok != "fast-token" {
		t.Fatalf("fast endpoint: %q %v", tok, err)
	}
	if d := time.Since(start); d > 250*time.Millisecond {
		t.Fatalf("fast token waited behind the stalled one (%v)", d)
	}
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("stalled endpoint returned a token")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("metadata request has no timeout")
	}
}
