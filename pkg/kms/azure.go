package kms

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miteshpant/rewrap/pkg/rwp"
)

// AzureConfig configures Azure Key Vault or Managed HSM.
type AzureConfig struct {
	VaultURL   string `json:"vault_url"` // https://NAME.vault.azure.net or https://NAME.managedhsm.azure.net
	KeyName    string `json:"key_name"`
	KeyVersion string `json:"key_version,omitempty"`
	Algorithm  string `json:"algorithm,omitempty"` // A256KW (default, Managed HSM) or RSA-OAEP-256
}

// Azure wraps data keys with Azure Key Vault's wrapkey operation.
//
// The default algorithm, A256KW, needs an AES key (Managed HSM) and is
// quantum-resistant. RSA-OAEP-256 works with standard vaults but is
// quantum-vulnerable, so it is recorded as recipient type "kms:azure-rsa".
type Azure struct {
	VaultURL, KeyName, KeyVersion, Algorithm string
	Token                                    TokenSource
}

// NewAzure builds a provider authenticated with AZURE_ACCESS_TOKEN or managed identity.
func NewAzure(c AzureConfig) (*Azure, error) {
	if c.VaultURL == "" || c.KeyName == "" {
		return nil, errors.New("azure key vault: vault_url and key_name are required")
	}
	if c.Algorithm != "" && c.Algorithm != "A256KW" && c.Algorithm != "RSA-OAEP-256" {
		return nil, fmt.Errorf("azure key vault: unsupported algorithm %q", c.Algorithm)
	}
	return &Azure{VaultURL: c.VaultURL, KeyName: c.KeyName, KeyVersion: c.KeyVersion, Algorithm: c.Algorithm, Token: AzureDefaultToken}, nil
}

// AzureDefaultToken reads AZURE_ACCESS_TOKEN or asks the managed identity endpoint.
func AzureDefaultToken(ctx context.Context) (string, error) {
	if t := os.Getenv("AZURE_ACCESS_TOKEN"); t != "" {
		return t, nil
	}
	return cachedMetadataToken(ctx, "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fvault.azure.net",
		map[string]string{"Metadata": "true"})
}

var (
	tokenMu    sync.Mutex
	tokenCache = map[string]cachedToken{}
)

type cachedToken struct {
	token   string
	expires time.Time
}

// cachedMetadataToken fetches a token from a cloud metadata endpoint and
// caches it until five minutes before it expires. The endpoints rate-limit:
// fetching a token for every KMS call throttles large migrations.
func cachedMetadataToken(ctx context.Context, url string, headers map[string]string) (string, error) {
	tokenMu.Lock()
	defer tokenMu.Unlock()
	if c, ok := tokenCache[url]; ok && time.Now().Before(c.expires) {
		return c.token, nil
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("no access token: set the token environment variable or run on the cloud with an identity (%w)", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	var v struct {
		AccessToken string          `json:"access_token"`
		ExpiresIn   json.RawMessage `json:"expires_in"`
	}
	if resp.StatusCode != 200 || json.Unmarshal(b, &v) != nil || v.AccessToken == "" {
		return "", fmt.Errorf("metadata token: HTTP %d", resp.StatusCode)
	}
	secs, _ := strconv.Atoi(strings.Trim(string(v.ExpiresIn), `"`))
	if secs <= 0 {
		secs = 300
	}
	ttl := time.Duration(secs)*time.Second - 5*time.Minute
	if ttl < 30*time.Second {
		ttl = time.Duration(secs) * time.Second / 2
	}
	tokenCache[url] = cachedToken{v.AccessToken, time.Now().Add(ttl)}
	return v.AccessToken, nil
}

func (a *Azure) alg() string {
	if a.Algorithm == "" {
		return "A256KW"
	}
	return a.Algorithm
}

// Type implements Provider.
func (a *Azure) Type() string {
	if a.alg() == "RSA-OAEP-256" {
		return "kms:azure-rsa"
	}
	return "kms:azure"
}

func (a *Azure) kid() string {
	k := strings.TrimRight(a.VaultURL, "/") + "/keys/" + a.KeyName
	if a.KeyVersion != "" {
		k += "/" + a.KeyVersion
	}
	return k
}

func (a *Azure) call(op string, value []byte) ([]byte, error) {
	c, cancel := ctx()
	defer cancel()
	tok, err := a.Token(c)
	if err != nil {
		return nil, err
	}
	var out struct {
		Value string `json:"value"`
	}
	in := map[string]string{"alg": a.alg(), "value": base64.RawURLEncoding.EncodeToString(value)}
	if err := doJSON(c, "POST", a.kid()+"/"+op+"?api-version=7.4", map[string]string{"Authorization": "Bearer " + tok}, in, &out); err != nil {
		return nil, err
	}
	return base64.RawURLEncoding.DecodeString(out.Value)
}

// Wrap implements rwp.Wrapper.
func (a *Azure) Wrap(dek []byte) (rwp.Recipient, error) {
	w, err := a.call("wrapkey", dek)
	if err != nil {
		return rwp.Recipient{}, err
	}
	return rwp.Recipient{Type: a.Type(), KID: a.kid(), Wrapped: w}, nil
}

// Unwrap implements rwp.Unwrapper.
func (a *Azure) Unwrap(r rwp.Recipient) ([]byte, error) {
	if !mine(r, a.Type(), a.kid()) {
		return nil, rwp.ErrNotForMe
	}
	return a.call("unwrapkey", r.Wrapped)
}

// AzureManagementToken reads AZURE_MANAGEMENT_TOKEN or asks the managed
// identity endpoint for an Azure Resource Manager token (used by the
// read-only Azure inventory).
func AzureManagementToken(ctx context.Context) (string, error) {
	if t := os.Getenv("AZURE_MANAGEMENT_TOKEN"); t != "" {
		return t, nil
	}
	return cachedMetadataToken(ctx, "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fmanagement.azure.com%2F",
		map[string]string{"Metadata": "true"})
}
