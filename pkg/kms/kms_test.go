package kms

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miteshpant/rewrap"
	"github.com/miteshpant/rewrap/pkg/keyring"
	"github.com/miteshpant/rewrap/pkg/policy"
	"github.com/miteshpant/rewrap/pkg/rwp"
)

// fakeCipher "encrypts" by prefixing a tag and XOR-ing; good enough to check
// that the provider round-trips what the service returns.
func seal(tag string, b []byte) []byte {
	out := []byte(tag + ":")
	for _, c := range b {
		out = append(out, c^0x42)
	}
	return out
}

func open(tag string, b []byte) ([]byte, error) {
	if !bytes.HasPrefix(b, []byte(tag+":")) {
		return nil, errors.New("bad ciphertext")
	}
	out := []byte{}
	for _, c := range b[len(tag)+1:] {
		out = append(out, c^0x42)
	}
	return out, nil
}

func roundTrip(t *testing.T, p Provider) {
	t.Helper()
	dek := make([]byte, 32)
	rand.Read(dek)
	r, err := p.Wrap(dek)
	if err != nil {
		t.Fatal(err)
	}
	if r.Type != p.Type() || r.KID == "" || len(r.Wrapped) == 0 {
		t.Fatalf("recipient %+v", r)
	}
	got, err := p.Unwrap(r)
	if err != nil || !bytes.Equal(got, dek) {
		t.Fatalf("unwrap: %v", err)
	}
	// Recipients of another type or key are not ours.
	other := r
	other.Type = "kms:other"
	if _, err := p.Unwrap(other); !errors.Is(err, rwp.ErrNotForMe) {
		t.Fatalf("foreign type: %v", err)
	}
	other = r
	other.KID = "someone-else"
	if _, err := p.Unwrap(other); !errors.Is(err, rwp.ErrNotForMe) {
		t.Fatalf("foreign key: %v", err)
	}
}

// ---------------------------------------------------------------- Vault

func TestVaultTransit(t *testing.T) {
	var sawToken, sawNS string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawToken, sawNS = r.Header.Get("X-Vault-Token"), r.Header.Get("X-Vault-Namespace")
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		switch r.URL.Path {
		case "/v1/transit/encrypt/backups":
			pt, _ := base64.StdEncoding.DecodeString(body["plaintext"])
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"ciphertext": "vault:v1:" + base64.StdEncoding.EncodeToString(seal("v", pt))}})
		case "/v1/transit/decrypt/backups":
			raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(body["ciphertext"], "vault:v1:"))
			pt, err := open("v", raw)
			if err != nil {
				w.WriteHeader(400)
				json.NewEncoder(w).Encode(map[string]any{"errors": []string{"invalid ciphertext"}})
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"plaintext": base64.StdEncoding.EncodeToString(pt)}})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	p := &Vault{Addr: srv.URL, Token: "s.secret", Namespace: "team-a", Mount: "transit", Key: "backups"}
	roundTrip(t, p)
	if sawToken != "s.secret" || sawNS != "team-a" {
		t.Fatalf("headers token=%q ns=%q", sawToken, sawNS)
	}
	// Server errors surface with the service's message.
	r, _ := p.Wrap(make([]byte, 32))
	r.Wrapped = []byte("vault:v1:AAAA")
	if _, err := p.Unwrap(r); err == nil || !strings.Contains(err.Error(), "invalid ciphertext") {
		t.Fatalf("error not surfaced: %v", err)
	}
}

// QA CRYPTO-9: Vault Transit also encrypts with RSA keys. kms:vault is rated
// quantum-safe, so wrapping with an RSA transit key must be refused.
func TestVaultRefusesRSATransitKey(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// An RSA-2048 OAEP ciphertext is 256 bytes.
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"ciphertext": "vault:v1:" + base64.StdEncoding.EncodeToString(make([]byte, 256))}})
	}))
	defer srv.Close()
	p := &Vault{Addr: srv.URL, Token: "t", Key: "rsa"}
	if _, err := p.Wrap(make([]byte, 32)); err == nil || !strings.Contains(err.Error(), "RSA") {
		t.Fatalf("wrapped with an RSA transit key: %v", err)
	}
}

// ---------------------------------------------------------------- AWS

func TestAWSKMS(t *testing.T) {
	var mu sync.Mutex
	var contexts []map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := r.Header.Get("X-Amz-Target")
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256") {
			w.WriteHeader(403)
			return
		}
		var body struct {
			KeyId             string
			Plaintext         []byte
			CiphertextBlob    []byte
			EncryptionContext map[string]string
		}
		json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		contexts = append(contexts, body.EncryptionContext)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		switch target {
		case "TrentService.Encrypt":
			json.NewEncoder(w).Encode(map[string]any{"CiphertextBlob": seal("aws", body.Plaintext), "KeyId": body.KeyId})
		case "TrentService.Decrypt":
			pt, err := open("aws", body.CiphertextBlob)
			if err != nil {
				w.WriteHeader(400)
				json.NewEncoder(w).Encode(map[string]string{"__type": "InvalidCiphertextException", "message": "bad"})
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"Plaintext": pt, "KeyId": body.KeyId})
		default:
			w.WriteHeader(400)
		}
	}))
	defer srv.Close()
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDTEST")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secret")
	t.Setenv("AWS_REGION", "eu-west-1")
	p, err := NewAWS(AWSConfig{KeyID: "arn:aws:kms:eu-west-1:111122223333:key/abc", Endpoint: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, p)
	for _, c := range contexts {
		if c["rewrap"] != "v1" {
			t.Fatalf("encryption context not bound: %v", c)
		}
	}
}

// ---------------------------------------------------------------- GCP

func TestGCPKMS(t *testing.T) {
	const name = "projects/p/locations/global/keyRings/r/cryptoKeys/k"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer gcp-token" {
			w.WriteHeader(401)
			return
		}
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		aad, _ := base64.StdEncoding.DecodeString(body["additionalAuthenticatedData"])
		if string(aad) != "rewrap/v1" {
			w.WriteHeader(400)
			return
		}
		switch r.URL.Path {
		case "/v1/" + name + ":encrypt":
			pt, _ := base64.StdEncoding.DecodeString(body["plaintext"])
			json.NewEncoder(w).Encode(map[string]string{"name": name + "/cryptoKeyVersions/1", "ciphertext": base64.StdEncoding.EncodeToString(seal("gcp", pt))})
		case "/v1/" + name + ":decrypt":
			ct, _ := base64.StdEncoding.DecodeString(body["ciphertext"])
			pt, err := open("gcp", ct)
			if err != nil {
				w.WriteHeader(400)
				io.WriteString(w, `{"error":{"message":"Decryption failed"}}`)
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"plaintext": base64.StdEncoding.EncodeToString(pt)})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	p := &GCP{KeyName: name, Endpoint: srv.URL, Token: StaticToken("gcp-token")}
	roundTrip(t, p)
}

// ---------------------------------------------------------------- Azure

func TestAzureKeyVault(t *testing.T) {
	var sawAlg string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer az-token" || r.URL.Query().Get("api-version") == "" {
			w.WriteHeader(401)
			return
		}
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		sawAlg = body["alg"]
		in, _ := base64.RawURLEncoding.DecodeString(body["value"])
		switch {
		case strings.HasSuffix(r.URL.Path, "/wrapkey"):
			json.NewEncoder(w).Encode(map[string]string{"kid": "https://v.vault.azure.net/keys/rewrap/123", "value": base64.RawURLEncoding.EncodeToString(seal("az", in))})
		case strings.HasSuffix(r.URL.Path, "/unwrapkey"):
			pt, err := open("az", in)
			if err != nil {
				w.WriteHeader(400)
				io.WriteString(w, `{"error":{"message":"bad"}}`)
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"value": base64.RawURLEncoding.EncodeToString(pt)})
		}
	}))
	defer srv.Close()
	p := &Azure{VaultURL: srv.URL, KeyName: "rewrap", Token: StaticToken("az-token")}
	roundTrip(t, p)
	if sawAlg != "A256KW" || p.Type() != "kms:azure" {
		t.Fatalf("default should be symmetric A256KW: alg=%s type=%s", sawAlg, p.Type())
	}
	rsa := &Azure{VaultURL: srv.URL, KeyName: "rewrap", Algorithm: "RSA-OAEP-256", Token: StaticToken("az-token")}
	roundTrip(t, rsa)
	if rsa.Type() != "kms:azure-rsa" {
		t.Fatalf("RSA wrapping must be visible in the recipient type, got %s", rsa.Type())
	}
}

// ---------------------------------------------------------------- config

func TestLoadConfigAndRegister(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		if strings.Contains(r.URL.Path, "encrypt") && !strings.Contains(r.URL.Path, "decrypt") {
			pt, _ := base64.StdEncoding.DecodeString(body["plaintext"])
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"ciphertext": "vault:v1:" + base64.StdEncoding.EncodeToString(seal("v", pt))}})
			return
		}
		raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(body["ciphertext"], "vault:v1:"))
		pt, _ := open("v", raw)
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"plaintext": base64.StdEncoding.EncodeToString(pt)}})
	}))
	defer srv.Close()
	t.Setenv("VAULT_TOKEN", "tok")
	cfg := filepath.Join(t.TempDir(), "kms.json")
	writeFile(t, cfg, `{"vault": {"addr": "`+srv.URL+`", "key": "backups"}}`)
	provs, err := LoadConfig(cfg)
	if err != nil || len(provs) != 1 || provs[0].Type() != "kms:vault" {
		t.Fatalf("LoadConfig: %v %v", provs, err)
	}

	ps := policy.Builtin()
	ps.Policies = append(ps.Policies, policy.Policy{Name: "vault-backups", KEM: "kms:vault", SecrecyYears: 25})
	kr, _ := keyring.Open(filepath.Join(t.TempDir(), "k.json"))
	c := rewrap.New(kr, ps)
	Register(c, provs)
	ct, err := c.Encrypt([]byte("in vault"), "vault-backups")
	if err != nil {
		t.Fatal(err)
	}
	pt, err := c.Decrypt(ct)
	if err != nil || string(pt) != "in vault" {
		t.Fatalf("decrypt via vault: %q %v", pt, err)
	}

	writeFile(t, cfg, `{"nope": {}}`)
	if _, err := LoadConfig(cfg); err == nil {
		t.Fatal("unknown provider accepted")
	}
}

type fakeProvider struct{ name string }

func (f fakeProvider) Type() string { return "kms:" + f.name }
func (f fakeProvider) Wrap(dek []byte) (rwp.Recipient, error) {
	return rwp.Recipient{Type: f.Type(), KID: f.name, Wrapped: seal("f", dek)}, nil
}
func (f fakeProvider) Unwrap(r rwp.Recipient) ([]byte, error) {
	if r.Type != f.Type() {
		return nil, rwp.ErrNotForMe
	}
	return open("f", r.Wrapped)
}

func TestFactoryRegistry(t *testing.T) {
	RegisterFactory("plugin", func(raw json.RawMessage) (Provider, error) {
		var c struct{ Name string }
		if err := json.Unmarshal(raw, &c); err != nil {
			return nil, err
		}
		return fakeProvider{c.Name}, nil
	})
	cfg := filepath.Join(t.TempDir(), "kms.json")
	writeFile(t, cfg, `{"plugin": {"name": "hsm-a"}}`)
	ps, err := LoadConfig(cfg)
	if err != nil || len(ps) != 1 || ps[0].Type() != "kms:hsm-a" {
		t.Fatalf("plugin provider: %v %v", ps, err)
	}
}

func TestThrottledCallsAreRetried(t *testing.T) {
	old := retryBase
	retryBase = time.Millisecond
	defer func() { retryBase = old }()
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls < 3 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			w.Write([]byte(`{"errors":["rate limit"]}`))
			return
		}
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	var out map[string]bool
	if err := doJSON(context.Background(), "POST", srv.URL, nil, map[string]string{}, &out); err != nil || !out["ok"] || calls != 3 {
		t.Fatalf("err %v calls %d", err, calls)
	}
	// Permanent errors are not retried.
	calls = 0
	deny := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusForbidden)
	}))
	defer deny.Close()
	if err := doJSON(context.Background(), "POST", deny.URL, nil, nil, nil); err == nil || calls != 1 {
		t.Fatalf("403 retried %d times: %v", calls, err)
	}
	// Cancellation stops retries.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	calls = 0
	if err := doJSON(ctx, "POST", srv.URL, nil, nil, nil); err == nil {
		t.Fatal("cancelled call succeeded")
	}
}

func TestMetadataTokensAreCached(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Write([]byte(`{"access_token":"t1","expires_in":3600}`))
	}))
	defer srv.Close()
	for i := 0; i < 100; i++ {
		tok, err := cachedMetadataToken(context.Background(), srv.URL, map[string]string{"Metadata": "true"})
		if err != nil || tok != "t1" {
			t.Fatalf("%v %q", err, tok)
		}
	}
	if calls != 1 {
		t.Fatalf("100 KMS calls fetched the token %d times", calls)
	}
	// Azure sends expires_in as a string.
	az := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"access_token":"t2","expires_in":"60"}`))
	}))
	defer az.Close()
	if tok, err := cachedMetadataToken(context.Background(), az.URL, nil); err != nil || tok != "t2" {
		t.Fatalf("%v %q", err, tok)
	}
}
