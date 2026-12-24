package cloudscan

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

func azureFake(t *testing.T) *httptest.Server {
	var srv *httptest.Server
	mux := http.NewServeMux()
	reply := func(w http.ResponseWriter, v any) { json.NewEncoder(w).Encode(v) }
	auth := func(h http.HandlerFunc, token string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+token {
				http.Error(w, `{"error":{"code":"Unauthorized"}}`, 401)
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("/subscriptions/sub1/providers/Microsoft.KeyVault/vaults", auth(func(w http.ResponseWriter, r *http.Request) {
		reply(w, map[string]any{"value": []any{map[string]any{"name": "kv1", "properties": map[string]any{"vaultUri": srv.URL + "/kv1/"}}}})
	}, "arm"))
	mux.HandleFunc("/subscriptions/sub1/providers/Microsoft.Network/applicationGateways", auth(func(w http.ResponseWriter, r *http.Request) {
		https := map[string]any{"properties": map[string]any{"protocol": "Https"}}
		reply(w, map[string]any{"value": []any{
			map[string]any{"name": "agw-old", "properties": map[string]any{"httpListeners": []any{https}}}, // no sslPolicy: 2015 default
			map[string]any{"name": "agw-new", "properties": map[string]any{"httpListeners": []any{https},
				"sslPolicy": map[string]any{"policyType": "Predefined", "policyName": "AppGwSslPolicy20220101S"}}},
			map[string]any{"name": "agw-custom", "properties": map[string]any{"httpListeners": []any{https},
				"sslPolicy": map[string]any{"policyType": "CustomV2", "minProtocolVersion": "TLSv1_2", "cipherSuites": []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_WITH_AES_256_GCM_SHA384"}}}},
			map[string]any{"name": "agw-http", "properties": map[string]any{"httpListeners": []any{map[string]any{"properties": map[string]any{"protocol": "Http"}}}}},
		}})
	}, "arm"))
	mux.HandleFunc("/kv1/keys", auth(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("page") == "" {
			reply(w, map[string]any{"value": []any{map[string]any{"kid": srv.URL + "/kv1/keys/rsa"}}, "nextLink": srv.URL + "/kv1/keys?api-version=7.4&page=2"})
			return
		}
		reply(w, map[string]any{"value": []any{map[string]any{"kid": srv.URL + "/kv1/keys/ec"}, map[string]any{"kid": srv.URL + "/kv1/keys/aes"}}})
	}, "vault"))
	key := func(kty, crv string, ops []string) http.HandlerFunc {
		return auth(func(w http.ResponseWriter, r *http.Request) {
			reply(w, map[string]any{"key": map[string]any{"kty": kty, "crv": crv, "key_ops": ops, "n": strings.Repeat("A", 342)}, "attributes": map[string]any{"enabled": true}})
		}, "vault")
	}
	mux.HandleFunc("/kv1/keys/rsa", key("RSA-HSM", "", []string{"wrapKey", "unwrapKey"}))
	mux.HandleFunc("/kv1/keys/ec", key("EC", "P-256", []string{"sign", "verify"}))
	mux.HandleFunc("/kv1/keys/aes", key("oct-HSM", "", []string{"wrapKey"}))
	mux.HandleFunc("/kv1/certificates", auth(func(w http.ResponseWriter, r *http.Request) {
		reply(w, map[string]any{"value": []any{map[string]any{"id": srv.URL + "/kv1/certificates/web"}}})
	}, "vault"))
	mux.HandleFunc("/kv1/certificates/web", auth(func(w http.ResponseWriter, r *http.Request) {
		reply(w, map[string]any{"policy": map[string]any{"key_props": map[string]any{"kty": "EC", "crv": "P-384"}}, "attributes": map[string]any{"enabled": true, "exp": 1}})
	}, "vault"))
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	allowTestVault(t, srv.URL)
	return srv
}

// allowTestVault lets the Key Vault token go to a local test server (plain
// http, not a Key Vault host name).
func allowTestVault(t *testing.T, base string) {
	old := vaultURLAllowed
	host := strings.TrimPrefix(base, "http://")
	vaultURLAllowed = func(u *url.URL) bool { return u.Host == host || old(u) }
	t.Cleanup(func() { vaultURLAllowed = old })
}

func TestAzure(t *testing.T) {
	srv := azureFake(t)
	cfg := AzureConfig{Subscriptions: []string{"sub1"}, ARMBase: srv.URL, Client: srv.Client(),
		ARMToken:   func(context.Context) (string, error) { return "arm", nil },
		VaultToken: func(context.Context) (string, error) { return "vault", nil }}
	res := ScanAzure(context.Background(), cfg, scan.Options{SecrecyYears: 10})
	by := map[string]scan.Finding{}
	for _, f := range res.Findings {
		by[f.Location] = f
	}
	has := func(f scan.Finding, n string) bool {
		for _, a := range f.Algorithms {
			if a.Name == n {
				return true
			}
		}
		return false
	}
	if f := by["azure://keyvault/kv1/keys/rsa"]; !f.QuantumVulnerable || f.Risk != algo.RiskCritical || f.Labels["key_type"] != "RSA-HSM" {
		t.Errorf("RSA wrap key: %+v", f)
	}
	if f := by["azure://keyvault/kv1/keys/ec"]; !f.QuantumVulnerable || !has(f, "ECDSA-P-256") {
		t.Errorf("EC signing key: %+v", f)
	}
	if f, ok := by["azure://keyvault/kv1/keys/aes"]; !ok || f.QuantumVulnerable || f.Risk != algo.RiskNone {
		t.Errorf("AES key: %+v", f)
	}
	if f := by["azure://keyvault/kv1/certificates/web"]; !f.QuantumVulnerable || !has(f, "ECDSA-P-384") || f.Labels["expired"] != "yes" {
		t.Errorf("certificate: %+v", f)
	}
	if f := by["azure://appgw/sub1/agw-old"]; !f.QuantumVulnerable || !has(f, "TLS 1.0") || !has(f, "TLS 1.1") {
		t.Errorf("2015 default policy: %+v", f)
	}
	if f := by["azure://appgw/sub1/agw-new"]; !f.QuantumVulnerable || has(f, "TLS 1.0") || has(f, "TLS 1.1") {
		t.Errorf("2022 strict policy: %+v", f)
	}
	if f := by["azure://appgw/sub1/agw-custom"]; f.Labels["rsa_key_transport"] != "TLS_RSA_WITH_AES_256_GCM_SHA384" || has(f, "TLS 1.0") {
		t.Errorf("custom policy: %+v", f)
	}
	if _, ok := by["azure://appgw/sub1/agw-http"]; ok {
		t.Error("gateway without HTTPS listeners reported")
	}
	if len(res.ErrorList) != 0 || res.Summary.Objects != 8 {
		t.Errorf("errors %v objects %d", res.ErrorList, res.Summary.Objects)
	}
}

// A token that is refused is an error for that part, and the scan is not
// presented as a complete assessment.
func TestAzureDenied(t *testing.T) {
	srv := azureFake(t)
	cfg := AzureConfig{Subscriptions: []string{"sub1"}, ARMBase: srv.URL, Client: srv.Client(),
		ARMToken:   func(context.Context) (string, error) { return "wrong", nil },
		VaultToken: func(context.Context) (string, error) { return "vault", nil }}
	res := ScanAzure(context.Background(), cfg, scan.Options{})
	if len(res.ErrorList) == 0 || res.Assessment == scan.AssessmentComplete {
		t.Fatalf("denied ARM: errors %v assessment %s", res.ErrorList, res.Assessment)
	}
}

// The Key Vault token goes only to Key Vault hosts over https, and links a
// vault returns (nextLink, kid, certificate id) or redirects are followed
// only on the vault's own host.
func TestAzureVaultTokenStaysOnTheVault(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://kv1.vault.azure.net":          true,
		"https://hsm.managedhsm.azure.net":     true,
		"https://kv.vault.usgovcloudapi.net":   true,
		"http://kv1.vault.azure.net":           false,
		"https://evil.example.com":             false,
		"https://kv1.vault.azure.net.evil.com": false,
		"https://vault.azure.net":              false,
		"https://user:pw@kv1.vault.azure.net":  false,
		"https://evil.com/.vault.azure.net":    false,
	} {
		u, _ := url.Parse(raw)
		if got := vaultURLAllowed(u); got != want {
			t.Errorf("%s: allowed %v, want %v", raw, got, want)
		}
	}

	var leaked int32
	thief := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			atomic.AddInt32(&leaked, 1)
		}
		w.Write([]byte(`{"value":[]}`))
	}))
	defer thief.Close()
	var vault *httptest.Server
	vault = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/kv/keys":
			json.NewEncoder(w).Encode(map[string]any{"value": []any{
				map[string]any{"kid": thief.URL + "/kv/keys/stolen"},
				map[string]any{"kid": vault.URL + "/kv/keys/redirect"},
			}, "nextLink": thief.URL + "/kv/keys?page=2"})
		case "/kv/keys/redirect":
			http.Redirect(w, r, thief.URL+"/kv/keys/x", http.StatusFound)
		case "/kv/certificates":
			json.NewEncoder(w).Encode(map[string]any{"value": []any{map[string]any{"id": thief.URL + "/kv/certificates/c"}}, "nextLink": "https://" + strings.TrimPrefix(thief.URL, "http://") + "/c"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer vault.Close()
	allowTestVault(t, vault.URL)
	cfg := AzureConfig{Vaults: []string{vault.URL + "/kv", thief.URL + "/other", "http://kv2.vault.azure.net"},
		VaultToken: func(context.Context) (string, error) { return "vault-secret", nil }}
	res := ScanAzure(context.Background(), cfg, scan.Options{})
	if n := atomic.LoadInt32(&leaked); n != 0 {
		t.Fatalf("token sent to another host %d times", n)
	}
	joined := strings.Join(res.ErrorList, "\n")
	for _, want := range []string{"leaves the vault", "not a Key Vault URL", "redirect"} {
		if !strings.Contains(joined, want) {
			t.Errorf("errors lack %q: %s", want, joined)
		}
	}
	if strings.Contains(joined, "vault-secret") {
		t.Fatal("token in errors")
	}
}

// ARM's nextLink is followed only on the ARM host.
func TestAzureARMTokenStaysOnARM(t *testing.T) {
	var leaked int32
	thief := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			atomic.AddInt32(&leaked, 1)
		}
		w.Write([]byte(`{"value":[]}`))
	}))
	defer thief.Close()
	arm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"value": []any{}, "nextLink": thief.URL + "/next"})
	}))
	defer arm.Close()
	res := ScanAzure(context.Background(), AzureConfig{Subscriptions: []string{"s"}, ARMBase: arm.URL,
		ARMToken: func(context.Context) (string, error) { return "arm-secret", nil }}, scan.Options{})
	if atomic.LoadInt32(&leaked) != 0 || len(res.ErrorList) != 2 {
		t.Fatalf("leaked %d, errors %v", leaked, res.ErrorList)
	}
}
