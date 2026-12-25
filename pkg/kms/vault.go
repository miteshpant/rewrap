package kms

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"

	"github.com/miteshpant/rewrap/pkg/policy"
	"github.com/miteshpant/rewrap/pkg/rwp"
)

// VaultConfig configures Vault/OpenBao Transit.
type VaultConfig struct {
	Addr      string `json:"addr,omitempty"`      // default $VAULT_ADDR
	Namespace string `json:"namespace,omitempty"` // default $VAULT_NAMESPACE
	Mount     string `json:"mount,omitempty"`     // default "transit"
	Key       string `json:"key"`
	TokenEnv  string `json:"token_env,omitempty"` // default VAULT_TOKEN
	// AllowHTTP accepts a plain http:// address on another machine. Off by
	// default: the token and every data key would cross the network
	// unencrypted. http:// to this machine (localhost) is always accepted.
	AllowHTTP bool `json:"allow_http,omitempty"`
}

// Vault wraps data keys with the Transit secrets engine of HashiCorp Vault or
// OpenBao. Use an aes256-gcm96 transit key.
type Vault struct {
	Addr, Token, Namespace, Mount, Key string
}

// NewVault builds a Vault provider from config and environment.
func NewVault(c VaultConfig) (*Vault, error) {
	v := &Vault{Addr: c.Addr, Namespace: c.Namespace, Mount: c.Mount, Key: c.Key}
	if v.Addr == "" {
		v.Addr = os.Getenv("VAULT_ADDR")
	}
	if v.Namespace == "" {
		v.Namespace = os.Getenv("VAULT_NAMESPACE")
	}
	env := c.TokenEnv
	if env == "" {
		env = "VAULT_TOKEN"
	}
	v.Token = os.Getenv(env)
	switch {
	case v.Addr == "":
		return nil, errors.New("vault: addr (or VAULT_ADDR) is required")
	case v.Key == "":
		return nil, errors.New("vault: key is required")
	case v.Token == "":
		return nil, errors.New("vault: token not set (" + env + ")")
	}
	if err := checkVaultAddr(v.Addr, c.AllowHTTP); err != nil {
		return nil, err
	}
	return v, nil
}

// checkVaultAddr accepts https, and http only to this machine unless
// allowHTTP is set.
func checkVaultAddr(addr string, allowHTTP bool) error {
	u, err := url.Parse(addr)
	if err != nil || u.Host == "" {
		return fmt.Errorf("vault: addr %q is not a URL such as https://vault.example.com:8200", addr)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		h := u.Hostname()
		if ip := net.ParseIP(h); h == "localhost" || ip != nil && ip.IsLoopback() || allowHTTP {
			return nil
		}
		return fmt.Errorf("vault: addr %s is plain http: the token and every data key would cross the network unencrypted. Use https, or set \"allow_http\": true in the vault section if the network is trusted", addr)
	}
	return fmt.Errorf("vault: addr %q must start with https://", addr)
}

// Type implements Provider.
func (v *Vault) Type() string { return "kms:vault" }

func (v *Vault) kid() string { return v.mount() + "/" + v.Key }

func (v *Vault) mount() string {
	if v.Mount == "" {
		return "transit"
	}
	return strings.Trim(v.Mount, "/")
}

func (v *Vault) headers() map[string]string {
	h := map[string]string{"X-Vault-Token": v.Token}
	if v.Namespace != "" {
		h["X-Vault-Namespace"] = v.Namespace
	}
	return h
}

func (v *Vault) url(op string) string {
	return strings.TrimRight(v.Addr, "/") + "/v1/" + v.mount() + "/" + op + "/" + v.Key
}

// Wrap implements rwp.Wrapper.
func (v *Vault) Wrap(dek []byte) (rwp.Recipient, error) {
	c, cancel := ctx()
	defer cancel()
	var out struct {
		Data struct {
			Ciphertext string `json:"ciphertext"`
		} `json:"data"`
	}
	err := doJSON(c, "POST", v.url("encrypt"), v.headers(), map[string]string{"plaintext": base64.StdEncoding.EncodeToString(dek)}, &out)
	if err != nil {
		return rwp.Recipient{}, err
	}
	// Transit also encrypts with RSA keys, which a quantum computer breaks.
	// kms:vault is rated quantum-safe, so refuse to write one that is not.
	if policy.VaultWrapIsRSA([]byte(out.Data.Ciphertext)) {
		return rwp.Recipient{}, fmt.Errorf("vault: transit key %q wraps with RSA, which is quantum-vulnerable: use an aes256-gcm96 key", v.Key)
	}
	return rwp.Recipient{Type: v.Type(), KID: v.kid(), Wrapped: []byte(out.Data.Ciphertext)}, nil
}

// Unwrap implements rwp.Unwrapper.
func (v *Vault) Unwrap(r rwp.Recipient) ([]byte, error) {
	if !mine(r, v.Type(), v.kid()) {
		return nil, rwp.ErrNotForMe
	}
	c, cancel := ctx()
	defer cancel()
	var out struct {
		Data struct {
			Plaintext string `json:"plaintext"`
		} `json:"data"`
	}
	if err := doJSON(c, "POST", v.url("decrypt"), v.headers(), map[string]string{"ciphertext": string(r.Wrapped)}, &out); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(out.Data.Plaintext)
}
