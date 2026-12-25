// Package kms wraps RWP data keys with external key management services:
// HashiCorp Vault / OpenBao Transit, AWS KMS, Google Cloud KMS and Azure Key
// Vault. The data key never leaves the process unwrapped; the KMS only sees
// the 32-byte DEK, never file contents.
//
// Symmetric KMS keys (AES-256) are considered quantum-resistant. Azure keys
// used with RSA-OAEP get the distinct recipient type "kms:azure-rsa" so
// scanners and policies can tell them apart.
package kms

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/miteshpant/rewrap"
	"github.com/miteshpant/rewrap/pkg/rwp"
)

// Provider is a KMS-backed recipient type.
type Provider interface {
	rewrap.Provider
	Type() string
}

// Register adds providers to a client under their recipient types.
func Register(c *rewrap.Client, ps []Provider) {
	for _, p := range ps {
		c.Register(p.Type(), p)
	}
}

// aad binds wrapped keys to Rewrap so a ciphertext cannot be replayed into
// another application using the same KMS key.
const aad = "rewrap/v1"

// Timeout bounds every KMS call.
var Timeout = 30 * time.Second

// TokenSource returns a bearer token.
type TokenSource func(ctx context.Context) (string, error)

// StaticToken returns a fixed token.
func StaticToken(tok string) TokenSource {
	return func(context.Context) (string, error) { return tok, nil }
}

func mine(r rwp.Recipient, typ, kid string) bool { return r.Type == typ && r.KID == kid }

// apiError is the error shape shared by the REST providers.
type apiError struct {
	Status int
	Msg    string

	retryAfter time.Duration
}

func (e *apiError) Error() string { return fmt.Sprintf("kms: HTTP %d: %s", e.Status, e.Msg) }

// Retries for throttled or failing KMS calls: 429 and 5xx responses and
// network errors are retried with exponential backoff (honouring
// Retry-After), up to retryAttempts tries. Large migrations make thousands
// of KMS calls; without this, a burst of throttling failed every file.
var (
	retryAttempts = 6
	retryBase     = 200 * time.Millisecond
	retryMax      = 20 * time.Second
)

// httpClient never follows redirects: a redirect would resend the KMS
// token (X-Vault-Token is not a header Go drops) and the data key in the
// body to wherever it points (REM-10). A KMS API does not redirect, so a
// 3xx is reported as an error.
var httpClient = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func retryable(status int) bool { return status == http.StatusTooManyRequests || status >= 500 }

func doJSON(ctx context.Context, method, url string, headers map[string]string, in, out any) error {
	var payload []byte
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		payload = b
	}
	var last error
	for attempt := 0; attempt < retryAttempts; attempt++ {
		if attempt > 0 {
			wait := min(retryBase<<(attempt-1), retryMax)
			var ae *apiError
			if errors.As(last, &ae) && ae.retryAfter > 0 {
				wait = min(ae.retryAfter, retryMax)
			}
			select {
			case <-ctx.Done():
				return fmt.Errorf("%w (after %v)", ctx.Err(), last)
			case <-time.After(wait):
			}
		}
		err := doOnce(ctx, method, url, headers, payload, out)
		if err == nil {
			return nil
		}
		last = err
		var ae *apiError
		if errors.As(err, &ae) && !retryable(ae.Status) {
			return err
		}
		if ctx.Err() != nil {
			return err
		}
	}
	return last
}

func doOnce(ctx context.Context, method, url string, headers map[string]string, payload []byte, out any) error {
	var body io.Reader
	if payload != nil {
		body = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		ae := &apiError{Status: resp.StatusCode, Msg: errorMessage(b)}
		if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s >= 0 {
			ae.retryAfter = time.Duration(s) * time.Second
		}
		return ae
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

// errorMessage extracts a message from Vault, Google and Azure error bodies.
func errorMessage(b []byte) string {
	var v struct {
		Errors []string `json:"errors"`
		Error  struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(b, &v) == nil {
		if len(v.Errors) > 0 {
			return v.Errors[0]
		}
		if v.Error.Message != "" {
			return v.Error.Message
		}
	}
	if len(b) > 200 {
		b = b[:200]
	}
	return string(b)
}

func ctx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), Timeout)
}

// Factory builds a provider from its JSON config section. Providers outside
// this package (for example the enterprise PKCS#11 HSM provider) register a
// factory under their section name.
type Factory func(raw json.RawMessage) (Provider, error)

var (
	factoriesMu sync.Mutex
	factories   = map[string]Factory{}
)

// RegisterFactory makes LoadConfig accept a new section name.
func RegisterFactory(name string, f Factory) {
	factoriesMu.Lock()
	defer factoriesMu.Unlock()
	factories[name] = f
}

// Config selects and configures providers (see LoadConfig).
type Config struct {
	Vault *VaultConfig `json:"vault,omitempty"`
	AWS   *AWSConfig   `json:"aws,omitempty"`
	GCP   *GCPConfig   `json:"gcp,omitempty"`
	Azure *AzureConfig `json:"azure,omitempty"`
}

// LoadConfig reads a JSON file such as
//
//	{"vault": {"addr": "https://vault:8200", "key": "rewrap"},
//	 "aws":   {"key_id": "arn:aws:kms:..."},
//	 "gcp":   {"key_name": "projects/.../cryptoKeys/rewrap"},
//	 "azure": {"vault_url": "https://x.managedhsm.azure.net", "key_name": "rewrap"}}
//
// Secrets come from the environment (VAULT_TOKEN, the AWS credential chain,
// GOOGLE_OAUTH_ACCESS_TOKEN or the GCE metadata server, AZURE_ACCESS_TOKEN or
// managed identity), never from the file.
func LoadConfig(path string) ([]Provider, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var sections map[string]json.RawMessage
	if err := json.Unmarshal(b, &sections); err != nil {
		return nil, fmt.Errorf("kms config %s: %w", path, err)
	}
	var ps []Provider
	builtin := map[string]bool{"vault": true, "aws": true, "gcp": true, "azure": true}
	for name, raw := range sections {
		if builtin[name] {
			continue
		}
		factoriesMu.Lock()
		f, ok := factories[name]
		factoriesMu.Unlock()
		if !ok {
			return nil, fmt.Errorf("kms config %s: unknown provider %q", path, name)
		}
		p, err := f(raw)
		if err != nil {
			return nil, fmt.Errorf("kms config %s: %s: %w", path, name, err)
		}
		ps = append(ps, p)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("kms config %s: %w", path, err)
	}
	if c.Vault != nil {
		v, err := NewVault(*c.Vault)
		if err != nil {
			return nil, err
		}
		ps = append(ps, v)
	}
	if c.AWS != nil {
		a, err := NewAWS(*c.AWS)
		if err != nil {
			return nil, err
		}
		ps = append(ps, a)
	}
	if c.GCP != nil {
		g, err := NewGCP(*c.GCP)
		if err != nil {
			return nil, err
		}
		ps = append(ps, g)
	}
	if c.Azure != nil {
		a, err := NewAzure(*c.Azure)
		if err != nil {
			return nil, err
		}
		ps = append(ps, a)
	}
	if len(ps) == 0 {
		return nil, errors.New("kms config: no provider configured")
	}
	return ps, nil
}
