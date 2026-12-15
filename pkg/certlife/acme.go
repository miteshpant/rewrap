// Package certlife reissues certificates: over ACME (Let's Encrypt or any
// private CA that speaks ACME, such as step-ca), into AWS Certificate
// Manager, and through cert-manager in Kubernetes.
//
// Public CAs do not issue post-quantum (ML-DSA) certificates yet. What can
// be done now is to replace weak, long-lived or expiring certificates with
// short-lived ones on a strong classical key, issued automatically: then
// moving to post-quantum certificates is a configuration change, not a
// project.
package certlife

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
)

// LetsEncrypt is the default ACME directory.
const LetsEncrypt = "https://acme-v02.api.letsencrypt.org/directory"

// KeyTypes that can be requested.
var KeyTypes = []string{"ecdsa-p256", "ecdsa-p384", "rsa-3072", "rsa-4096"}

// NewKey generates a private key of a type in KeyTypes.
func NewKey(keyType string) (crypto.Signer, error) {
	switch keyType {
	case "", "ecdsa-p256":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ecdsa-p384":
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "rsa-3072":
		return rsa.GenerateKey(rand.Reader, 3072)
	case "rsa-4096":
		return rsa.GenerateKey(rand.Reader, 4096)
	}
	return nil, fmt.Errorf("certlife: unknown key type %q (%s)", keyType, strings.Join(KeyTypes, ", "))
}

// ACMEOptions configure an ACME issuance.
type ACMEOptions struct {
	Directory  string // ACME directory URL (default Let's Encrypt)
	CABundle   []byte // PEM roots to trust for the ACME server itself (private CAs, Pebble)
	Email      string
	AccountKey string // file holding the ACME account key; created if missing
	EABKeyID   string // external account binding, for CAs that require it
	EABHMAC    []byte
	Domains    []string
	KeyType    string
	// HTTP-01: either listen on an address (":80") or write the challenge
	// files under a web server's root.
	HTTPListen string
	Webroot    string
	Timeout    time.Duration
}

// Issued is a new certificate and its key.
type Issued struct {
	Key      crypto.Signer
	KeyPEM   []byte
	Chain    [][]byte // DER, leaf first
	ChainPEM []byte   // leaf and intermediates
	Leaf     *x509.Certificate
}

// LeafPEM is the leaf certificate alone.
func (i *Issued) LeafPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: i.Chain[0]})
}

// IntermediatesPEM is the chain without the leaf.
func (i *Issued) IntermediatesPEM() []byte {
	var out []byte
	for _, c := range i.Chain[1:] {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c})...)
	}
	return out
}

func loadOrCreateAccountKey(path string) (crypto.Signer, error) {
	if b, err := os.ReadFile(path); err == nil {
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, fmt.Errorf("certlife: %s is not a PEM key", path)
		}
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("certlife: account key %s: %w", path, err)
		}
		s, ok := k.(crypto.Signer)
		if !ok {
			return nil, errors.New("certlife: account key cannot sign")
		}
		return s, nil
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return k, nil
}

// http01 answers HTTP-01 challenges.
type http01 struct {
	mu     sync.Mutex
	tokens map[string]string // path -> key authorization
}

func (h *http01) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	v, ok := h.tokens[r.URL.Path]
	h.mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	w.Write([]byte(v))
}

// IssueACME orders a certificate for the domains with a new key.
func IssueACME(ctx context.Context, o ACMEOptions) (*Issued, error) {
	if len(o.Domains) == 0 {
		return nil, errors.New("certlife: no domain names")
	}
	if (o.HTTPListen == "") == (o.Webroot == "") {
		return nil, errors.New("certlife: choose one way to answer the HTTP-01 challenge: a listen address or a webroot")
	}
	if o.Timeout == 0 {
		o.Timeout = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	if o.Directory == "" {
		o.Directory = LetsEncrypt
	}
	accountKey, err := loadOrCreateAccountKey(o.AccountKey)
	if err != nil {
		return nil, err
	}
	hc := &http.Client{Timeout: 60 * time.Second}
	if len(o.CABundle) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(o.CABundle) {
			return nil, errors.New("certlife: the ACME CA bundle is not valid PEM")
		}
		hc.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, Proxy: http.ProxyFromEnvironment}
	}
	client := &acme.Client{Key: accountKey, DirectoryURL: o.Directory, HTTPClient: hc, UserAgent: "rewrap"}
	acct := &acme.Account{}
	if o.Email != "" {
		acct.Contact = []string{"mailto:" + o.Email}
	}
	if o.EABKeyID != "" {
		acct.ExternalAccountBinding = &acme.ExternalAccountBinding{KID: o.EABKeyID, Key: o.EABHMAC}
	}
	if _, err := client.Register(ctx, acct, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, fmt.Errorf("certlife: ACME account: %w", err)
	}

	responder := &http01{tokens: map[string]string{}}
	if o.HTTPListen != "" {
		ln, err := net.Listen("tcp", o.HTTPListen)
		if err != nil {
			return nil, fmt.Errorf("certlife: HTTP-01 responder: %w", err)
		}
		srv := &http.Server{Handler: responder, ReadHeaderTimeout: 10 * time.Second}
		go srv.Serve(ln)
		defer srv.Close()
	}
	var written []string
	defer func() {
		for _, p := range written {
			os.Remove(p)
		}
	}()

	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(o.Domains...))
	if err != nil {
		return nil, fmt.Errorf("certlife: ACME order: %w", err)
	}
	for _, u := range order.AuthzURLs {
		z, err := client.GetAuthorization(ctx, u)
		if err != nil {
			return nil, err
		}
		if z.Status == acme.StatusValid {
			continue
		}
		var chal *acme.Challenge
		for _, c := range z.Challenges {
			if c.Type == "http-01" {
				chal = c
			}
		}
		if chal == nil {
			return nil, fmt.Errorf("certlife: %s: the CA offers no HTTP-01 challenge", z.Identifier.Value)
		}
		resp, err := client.HTTP01ChallengeResponse(chal.Token)
		if err != nil {
			return nil, err
		}
		path := client.HTTP01ChallengePath(chal.Token)
		if o.Webroot != "" {
			f := filepath.Join(o.Webroot, filepath.FromSlash(strings.TrimPrefix(path, "/")))
			if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
				return nil, err
			}
			if err := os.WriteFile(f, []byte(resp), 0o644); err != nil {
				return nil, err
			}
			written = append(written, f)
		} else {
			responder.mu.Lock()
			responder.tokens[path] = resp
			responder.mu.Unlock()
		}
		if _, err := client.Accept(ctx, chal); err != nil {
			return nil, fmt.Errorf("certlife: %s: %w", z.Identifier.Value, err)
		}
		if _, err := client.WaitAuthorization(ctx, z.URI); err != nil {
			return nil, fmt.Errorf("certlife: %s: validation failed: %w", z.Identifier.Value, err)
		}
	}
	if _, err := client.WaitOrder(ctx, order.URI); err != nil {
		return nil, fmt.Errorf("certlife: ACME order: %w", err)
	}
	key, err := NewKey(o.KeyType)
	if err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: o.Domains[0]}, DNSNames: o.Domains}, key)
	if err != nil {
		return nil, err
	}
	chain, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return nil, fmt.Errorf("certlife: ACME finalize: %w", err)
	}
	return newIssued(key, chain)
}

func newIssued(key crypto.Signer, chain [][]byte) (*Issued, error) {
	if len(chain) == 0 {
		return nil, errors.New("certlife: the CA returned no certificate")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	is := &Issued{Key: key, Chain: chain, Leaf: leaf, KeyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})}
	for _, c := range chain {
		is.ChainPEM = append(is.ChainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c})...)
	}
	return is, nil
}

// ReadCertificate reads the first certificate of a PEM or DER file.
func ReadCertificate(path string) (*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if blk, _ := pem.Decode(b); blk != nil {
		b = blk.Bytes
	}
	return x509.ParseCertificate(b)
}

// Names returns the DNS names a certificate covers (its subject's common
// name when it has no SAN).
func Names(c *x509.Certificate) []string {
	if len(c.DNSNames) > 0 {
		return c.DNSNames
	}
	if c.Subject.CommonName != "" {
		return []string{c.Subject.CommonName}
	}
	return nil
}

// KeyName describes a certificate's key: RSA-2048, ECDSA-P256.
func KeyName(c *x509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA-%d", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA-" + strings.ReplaceAll(k.Curve.Params().Name, "-", "")
	}
	return c.PublicKeyAlgorithm.String()
}

// Install writes the new certificate chain and key over the old files after
// copying the old ones to name.bak-YYYYMMDDHHMMSS. It stages both files
// completely (written, synced, owner and mode set) before replacing either,
// and puts the first back if the second cannot be replaced, so the
// certificate and key never mismatch. A path that is a symbolic link (the
// certbot live/ layout) is written at its target and the link kept. The
// files keep their owner, group and mode (a new key file is 0600). Backups
// are created exclusively, never over an existing file. If nothing could
// be installed, the new chain and key are saved in a private folder that
// the error names, so the newly issued key is not lost.
func Install(certPath, keyPath string, is *Issued) (backups []string, err error) {
	stamp := time.Now().UTC().Format("20060102150405")
	type file struct {
		path, target string
		data         []byte
		mode         os.FileMode
		old          []byte
		had          bool
		tmp          string
	}
	var files []*file
	for _, f := range []*file{{path: certPath, data: is.ChainPEM, mode: 0o644}, {path: keyPath, data: is.KeyPEM, mode: 0o600}} {
		if f.path != "" {
			files = append(files, f)
		}
	}
	cleanup := func() {
		for _, f := range files {
			if f.tmp != "" {
				os.Remove(f.tmp)
			}
		}
	}
	rescue := func(cause error) error {
		cleanup()
		dir, derr := os.MkdirTemp("", "rewrap-renewed-*")
		if derr == nil {
			os.WriteFile(filepath.Join(dir, "chain.pem"), is.ChainPEM, 0o600)
			if werr := os.WriteFile(filepath.Join(dir, "key.pem"), is.KeyPEM, 0o600); werr == nil {
				return fmt.Errorf("%w; nothing was replaced, and the newly issued certificate and key are saved in %s", cause, dir)
			}
		}
		return fmt.Errorf("%w; nothing was replaced", cause)
	}

	// 1. Stage everything; replace nothing yet.
	for _, f := range files {
		f.target = f.path
		if t, err := filepath.EvalSymlinks(f.path); err == nil {
			f.target = t
		}
		fi, statErr := os.Stat(f.target)
		if statErr == nil {
			f.mode, f.had = fi.Mode().Perm(), true
			if f.old, err = os.ReadFile(f.target); err != nil {
				return backups, rescue(err)
			}
			b, err := writeBackup(f.target, stamp, f.old)
			if err != nil {
				return backups, rescue(err)
			}
			backups = append(backups, b)
		}
		tmp, err := os.CreateTemp(filepath.Dir(f.target), ".rewrap-cert-*")
		if err != nil {
			return backups, rescue(err)
		}
		f.tmp = tmp.Name()
		_, werr := tmp.Write(f.data)
		if werr == nil {
			werr = tmp.Chmod(f.mode)
		}
		if werr == nil && statErr == nil {
			werr = keepOwner(tmp, fi)
		}
		if werr == nil {
			werr = tmp.Sync()
		}
		tmp.Close()
		if werr != nil {
			return backups, rescue(werr)
		}
	}

	// 2. Replace, putting back what was replaced if a later step fails.
	for i, f := range files {
		if err := os.Rename(f.tmp, f.target); err != nil {
			for _, done := range files[:i] {
				if done.had {
					restore(done.target, done.old, done.mode)
				}
			}
			return backups, rescue(err)
		}
		f.tmp = ""
	}
	return backups, nil
}

// writeBackup copies the old file next to it under a name that did not
// exist: created exclusively and without following links, so nobody who can
// write the folder can have the old key written into a file of theirs.
func writeBackup(path, stamp string, data []byte) (string, error) {
	for n := 0; n < 100; n++ {
		name := path + ".bak-" + stamp
		if n > 0 {
			name += fmt.Sprintf("-%d", n)
		}
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|noFollow, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		_, werr := f.Write(data)
		if werr == nil {
			werr = f.Sync()
		}
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			os.Remove(name)
			return "", werr
		}
		return name, nil
	}
	return "", fmt.Errorf("certlife: no free backup name for %s", path)
}

// restore puts an old file's content back after a failed replace.
func restore(path string, old []byte, mode os.FileMode) {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".rewrap-cert-*")
	if err != nil {
		return
	}
	tmp.Write(old)
	tmp.Chmod(mode)
	tmp.Sync()
	tmp.Close()
	if os.Rename(tmp.Name(), path) != nil {
		os.Remove(tmp.Name())
	}
}

// DecodeHMAC decodes an EAB HMAC key, which CAs hand out base64url-encoded.
func DecodeHMAC(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "=")); err == nil {
		return b, nil
	}
	return base64.StdEncoding.DecodeString(s)
}
