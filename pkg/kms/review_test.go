package kms

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// REM-10: a redirect from the Vault address must not carry the token and
// the data key to another server.
func TestVaultDoesNotFollowRedirects(t *testing.T) {
	var leaked atomic.Bool
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "" {
			leaked.Store(true)
		}
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"ciphertext": "vault:v1:" + base64.StdEncoding.EncodeToString(make([]byte, 60))}})
	}))
	defer evil.Close()
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer front.Close()
	p := &Vault{Addr: front.URL, Token: "s.SECRET", Key: "rewrap"}
	if _, err := p.Wrap(make([]byte, 32)); err == nil {
		t.Fatal("wrapped through a redirect")
	}
	if leaked.Load() {
		t.Fatal("the token followed the redirect")
	}
}

// REM-10: plain http to another machine sends the token and data keys in
// the clear: refused unless asked for.
func TestVaultRefusesPlainHTTP(t *testing.T) {
	t.Setenv("VAULT_TOKEN", "s.x")
	for addr, ok := range map[string]bool{
		"https://vault.example.com:8200": true,
		"http://127.0.0.1:8200":          true,
		"http://localhost:8200":          true,
		"http://[::1]:8200":              true,
		"http://vault.example.com:8200":  false,
		"http://10.0.0.5:8200":           false,
		"ftp://vault.example.com":        false,
		"vault.example.com:8200":         false,
	} {
		_, err := NewVault(VaultConfig{Addr: addr, Key: "k"})
		if (err == nil) != ok {
			t.Errorf("%s: err %v", addr, err)
		}
	}
	if _, err := NewVault(VaultConfig{Addr: "http://vault.example.com:8200", Key: "k", AllowHTTP: true}); err != nil {
		t.Fatalf("allow_http: %v", err)
	}
	_, err := NewVault(VaultConfig{Addr: "http://vault.example.com:8200", Key: "k"})
	if err == nil || !strings.Contains(err.Error(), "allow_http") {
		t.Fatalf("error does not say how: %v", err)
	}
}
