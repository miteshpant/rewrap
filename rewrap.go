// Package rewrap is the Go SDK for Rewrap: encryption by policy, with
// algorithms that can be upgraded without touching application code.
//
//	kr, _ := keyring.Open(keyring.DefaultPath())
//	c := rewrap.New(kr, policy.Builtin())
//	ct, _ := c.Encrypt(data, "pq-hybrid-25y")
//	pt, _ := c.Decrypt(ct)
//
// Applications name a policy, never an algorithm. When the policy changes,
// existing ciphertexts are upgraded with Rewrap, which replaces the wrapped
// data keys and leaves the encrypted payload untouched.
package rewrap

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"sync"

	"github.com/miteshpant/rewrap/pkg/keyring"
	"github.com/miteshpant/rewrap/pkg/policy"
	"github.com/miteshpant/rewrap/pkg/rwp"
)

// Version is the SDK version, set at build time for releases.
var Version = "0.9.5"

// Provider wraps and unwraps data keys for one recipient type, e.g. a KMS.
type Provider interface {
	rwp.Wrapper
	rwp.Unwrapper
}

// Client encrypts and decrypts by policy.
type Client struct {
	Keys     *keyring.Keyring
	Policies *policy.Set

	mu        sync.RWMutex
	providers map[string]Provider
}

// New returns a client using a keyring and a policy set.
func New(kr *keyring.Keyring, ps *policy.Set) *Client {
	if ps == nil {
		ps = policy.Builtin()
	}
	return &Client{Keys: kr, Policies: ps, providers: map[string]Provider{}}
}

// Register adds a provider for a recipient type such as "kms:aws".
func (c *Client) Register(recipientType string, p Provider) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.providers[recipientType] = p
}

// HasProvider reports whether a provider is registered for recipientType.
func (c *Client) HasProvider(recipientType string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	_, ok := c.providers[recipientType]
	return ok
}

func (c *Client) policy(name string) (policy.Policy, error) {
	if name == "" {
		name = c.Policies.Default
	}
	p, ok := c.Policies.Get(name)
	if !ok {
		return p, fmt.Errorf("rewrap: unknown policy %q (known: %v)", name, c.Policies.Names())
	}
	return p, nil
}

// Wrappers returns the recipients that data under the named policy is
// encrypted to.
func (c *Client) Wrappers(policyName string) (policy.Policy, []rwp.Wrapper, error) {
	p, err := c.policy(policyName)
	if err != nil {
		return p, nil, err
	}
	c.mu.RLock()
	prov, ok := c.providers[p.KEM]
	c.mu.RUnlock()
	if ok {
		return p, []rwp.Wrapper{prov}, nil
	}
	if c.Keys == nil {
		return p, nil, fmt.Errorf("rewrap: no keyring configured")
	}
	k, err := c.Keys.Active(p.KEM)
	if err != nil {
		return p, nil, err
	}
	w, err := c.Keys.Recipient(k.KID)
	if err != nil {
		return p, nil, err
	}
	return p, []rwp.Wrapper{w}, nil
}

// Identities returns every identity that can unwrap data keys.
func (c *Client) Identities() []rwp.Unwrapper {
	var ids []rwp.Unwrapper
	if c.Keys != nil {
		ids = c.Keys.Identities()
	}
	c.mu.RLock()
	for _, p := range c.providers {
		ids = append(ids, p)
	}
	c.mu.RUnlock()
	return ids
}

// EncryptStream encrypts src to dst under the named policy.
func (c *Client) EncryptStream(dst io.Writer, src io.Reader, policyName string, meta map[string]string) error {
	p, ws, err := c.Wrappers(policyName)
	if err != nil {
		return err
	}
	return rwp.Encrypt(dst, src, rwp.EncryptOptions{Policy: p.Name, Recipients: ws, Meta: meta})
}

// Encrypt encrypts a byte slice under the named policy ("" = default).
func (c *Client) Encrypt(plaintext []byte, policyName string) ([]byte, error) {
	var buf bytes.Buffer
	if err := c.EncryptStream(&buf, bytes.NewReader(plaintext), policyName, nil); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecryptStream decrypts an RWP stream. On error, discard anything written.
func (c *Client) DecryptStream(dst io.Writer, src io.Reader) (*rwp.Header, error) {
	return rwp.Decrypt(dst, src, c.Identities()...)
}

// Decrypt decrypts an RWP byte slice.
func (c *Client) Decrypt(ciphertext []byte) ([]byte, error) {
	var buf bytes.Buffer
	if _, err := c.DecryptStream(&buf, bytes.NewReader(ciphertext)); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// RewrapStream re-wraps the data key of src for the named policy.
func (c *Client) RewrapStream(dst io.Writer, src io.Reader, policyName string) error {
	p, ws, err := c.Wrappers(policyName)
	if err != nil {
		return err
	}
	return rwp.Rewrap(dst, src, c.Identities(), rwp.RewrapOptions{Policy: p.Name, Recipients: ws})
}

// RekeyStream re-encrypts src under the named policy with a fresh data key
// (full re-encryption, streaming). Unlike RewrapStream, nothing from the old
// file survives: a copy of the old file and its broken key reveal nothing
// about the new one. It returns the SHA-256 of the plaintext for
// verification. Metadata is carried over.
func (c *Client) RekeyStream(dst io.Writer, src io.Reader, policyName string) ([]byte, error) {
	p, ws, err := c.Wrappers(policyName)
	if err != nil {
		return nil, err
	}
	br := bufio.NewReaderSize(src, rwp.MaxHeaderSize+64)
	var meta map[string]string
	if prefix, err := br.Peek(8); err == nil {
		n := int(binary.BigEndian.Uint32(prefix[4:8]))
		if raw, err := br.Peek(min(8+n, rwp.MaxHeaderSize+8)); err == nil {
			if h, err := rwp.ReadHeader(bytes.NewReader(append(append([]byte{}, raw...), make([]byte, 32)...))); err == nil {
				meta = h.Meta
			}
		}
	}
	pr, pw := io.Pipe()
	h := sha256.New()
	go func() {
		_, err := rwp.Decrypt(io.MultiWriter(pw, h), br, c.Identities()...)
		pw.CloseWithError(err) // a failed or truncated decryption fails the encryption too
	}()
	err = rwp.Encrypt(dst, pr, rwp.EncryptOptions{Policy: p.Name, Recipients: ws, Meta: meta})
	pr.CloseWithError(err)
	if err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

// Rewrap upgrades a ciphertext to the named policy without re-encrypting
// the payload.
func (c *Client) Rewrap(ciphertext []byte, policyName string) ([]byte, error) {
	var buf bytes.Buffer
	if err := c.RewrapStream(&buf, bytes.NewReader(ciphertext), policyName); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Compliant reports whether a ciphertext meets the named policy. It reads
// only the header and needs no keys.
func (c *Client) Compliant(ciphertext []byte, policyName string) (bool, string, error) {
	h, err := Inspect(ciphertext)
	if err != nil {
		return false, "", err
	}
	p, err := c.policy(policyName)
	if err != nil {
		return false, "", err
	}
	ok, reason := c.Policies.Compliant(h, p.Name)
	return ok, reason, nil
}

// Inspect parses the (unauthenticated) header of a ciphertext.
func Inspect(ciphertext []byte) (*rwp.Header, error) {
	return rwp.ReadHeader(bytes.NewReader(ciphertext))
}
