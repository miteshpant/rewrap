package kms

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"os"
	"strings"

	"github.com/miteshpant/rewrap/pkg/rwp"
)

// GCPConfig configures Google Cloud KMS.
type GCPConfig struct {
	KeyName  string `json:"key_name"` // projects/P/locations/L/keyRings/R/cryptoKeys/K
	Endpoint string `json:"endpoint,omitempty"`
}

// GCP wraps data keys with a Cloud KMS symmetric key.
type GCP struct {
	KeyName  string
	Endpoint string
	Token    TokenSource
}

// NewGCP builds a provider that authenticates with GOOGLE_OAUTH_ACCESS_TOKEN
// or, on Google Cloud, the metadata server.
func NewGCP(c GCPConfig) (*GCP, error) {
	if c.KeyName == "" {
		return nil, errors.New("gcp kms: key_name is required")
	}
	return &GCP{KeyName: c.KeyName, Endpoint: c.Endpoint, Token: GCPDefaultToken}, nil
}

// GCPDefaultToken reads GOOGLE_OAUTH_ACCESS_TOKEN or asks the GCE metadata server.
func GCPDefaultToken(ctx context.Context) (string, error) {
	if t := os.Getenv("GOOGLE_OAUTH_ACCESS_TOKEN"); t != "" {
		return t, nil
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token", nil)
	req.Header.Set("Metadata-Flavor", "Google")
	return metadataToken(req)
}

// Type implements Provider.
func (g *GCP) Type() string { return "kms:gcp" }

func (g *GCP) url(op string) string {
	base := g.Endpoint
	if base == "" {
		base = "https://cloudkms.googleapis.com"
	}
	return strings.TrimRight(base, "/") + "/v1/" + g.KeyName + ":" + op
}

func (g *GCP) call(op string, in map[string]string, out any) error {
	c, cancel := ctx()
	defer cancel()
	tok, err := g.Token(c)
	if err != nil {
		return err
	}
	in["additionalAuthenticatedData"] = base64.StdEncoding.EncodeToString([]byte(aad))
	return doJSON(c, "POST", g.url(op), map[string]string{"Authorization": "Bearer " + tok}, in, out)
}

// Wrap implements rwp.Wrapper.
func (g *GCP) Wrap(dek []byte) (rwp.Recipient, error) {
	var out struct {
		Ciphertext string `json:"ciphertext"`
	}
	if err := g.call("encrypt", map[string]string{"plaintext": base64.StdEncoding.EncodeToString(dek)}, &out); err != nil {
		return rwp.Recipient{}, err
	}
	ct, err := base64.StdEncoding.DecodeString(out.Ciphertext)
	if err != nil {
		return rwp.Recipient{}, err
	}
	return rwp.Recipient{Type: g.Type(), KID: g.KeyName, Wrapped: ct}, nil
}

// Unwrap implements rwp.Unwrapper.
func (g *GCP) Unwrap(r rwp.Recipient) ([]byte, error) {
	if !mine(r, g.Type(), g.KeyName) {
		return nil, rwp.ErrNotForMe
	}
	var out struct {
		Plaintext string `json:"plaintext"`
	}
	if err := g.call("decrypt", map[string]string{"ciphertext": base64.StdEncoding.EncodeToString(r.Wrapped)}, &out); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(out.Plaintext)
}
