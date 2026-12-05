// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/miteshpant/rewrap/server"
	"github.com/miteshpant/rewrap/server/servertest"
)

// Every feature ships in the standard server: no build tag, no license key.
func TestStandardServerHasAllFeatures(t *testing.T) {
	t.Setenv("REWRAP_EE_CONFIG", "")
	db, key := servertest.DB(t)
	s, err := server.New(server.Config{DBPath: db, AuditKeyFile: key, AdminToken: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := loadExtensions(s); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	get := func(path string) int {
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		req.Header.Set("Authorization", "Bearer admin")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	for _, p := range []string{"/api/v1/ee/compliance", "/api/v1/ee/plan", "/api/v1/ee/users", "/api/v1/ee/audit/export"} {
		if code := get(p); code != 200 {
			t.Errorf("%s: %d, want 200", p, code)
		}
	}
	if code := get("/api/v1/ee/license"); code != 404 {
		t.Errorf("license endpoint still served: %d", code)
	}
}
