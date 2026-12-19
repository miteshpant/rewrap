package kms

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/miteshpant/rewrap/pkg/cloudauth"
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

// AzureDefaultToken reads AZURE_ACCESS_TOKEN or asks the managed identity endpoint.
func AzureDefaultToken(ctx context.Context) (string, error) { return cloudauth.AzureDefaultToken(ctx) }

// AzureManagementToken reads AZURE_MANAGEMENT_TOKEN or asks the managed
// identity endpoint for an Azure Resource Manager token (used by the
// read-only Azure inventory).
func AzureManagementToken(ctx context.Context) (string, error) {
	return cloudauth.AzureManagementToken(ctx)
}

// cachedMetadataToken fetches and caches a cloud metadata token (see
// cloudauth.MetadataToken).
func cachedMetadataToken(ctx context.Context, url string, headers map[string]string) (string, error) {
	return cloudauth.MetadataToken(ctx, url, headers)
}
