// Package keyring stores Rewrap KEM keys in a local JSON file.
//
// The local keyring is meant for development, CI and single-host use. Private
// keys are stored unencrypted in a file with mode 0600. In production, seal
// the keyring with a KMS (see pkg/kms) or keep only public keys here.
package keyring

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"time"

	"github.com/miteshpant/rewrap/pkg/kem"
	"github.com/miteshpant/rewrap/pkg/rwp"
	"github.com/miteshpant/rewrap/pkg/sig"
)

// Key statuses.
const (
	StatusActive  = "active"
	StatusRetired = "retired"
)

// Key is one KEM key pair (or public key only).
type Key struct {
	KID     string `json:"kid"`
	Scheme  string `json:"scheme"`
	Label   string `json:"label,omitempty"`
	Public  []byte `json:"public"`
	Private []byte `json:"private,omitempty"`
	Created string `json:"created"`
	Status  string `json:"status"`
}

// Keyring is a set of keys backed by a file.
type Keyring struct {
	mu   sync.Mutex
	path string
	keys []Key
	// Loose is set when the file can be read by other users (group or
	// other permission bits): its private keys are not protected.
	Loose bool
}

type fileFormat struct {
	Version int   `json:"version"`
	Keys    []Key `json:"keys"`
}

// DefaultPath returns $REWRAP_KEYRING or ~/.rewrap/keyring.json.
func DefaultPath() string {
	if p := os.Getenv("REWRAP_KEYRING"); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "rewrap-keyring.json"
	}
	return filepath.Join(home, ".rewrap", "keyring.json")
}

// Open loads the keyring at path. A missing file gives an empty keyring.
func Open(path string) (*Keyring, error) {
	kr := &Keyring{path: path}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return kr, nil
	}
	if err != nil {
		return nil, err
	}
	keys, err := parseFile(path, b)
	if err != nil {
		return nil, err
	}
	kr.keys = keys
	if fi, err := os.Stat(path); err == nil && runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		kr.Loose = true
	}
	return kr, nil
}

func parseFile(path string, b []byte) ([]Key, error) {
	var f fileFormat
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("keyring: %s: %w", path, err)
	}
	for _, k := range f.Keys {
		if err := check(k); err != nil {
			return nil, err
		}
	}
	return f.Keys, nil
}

// Path returns the file backing the keyring.
func (kr *Keyring) Path() string { return kr.path }

// Save writes the keyring atomically with mode 0600. It holds a lock
// file while it works and adds keys another process saved meanwhile, so
// two commands adding keys at once both keep theirs; the file and its
// folder are synced before Save returns.
func (kr *Keyring) Save() error {
	kr.mu.Lock()
	defer kr.mu.Unlock()
	dir := filepath.Dir(kr.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	unlock, err := lockFile(kr.path + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	if b, err := os.ReadFile(kr.path); err == nil {
		disk, err := parseFile(kr.path, b)
		if err != nil {
			return err
		}
		have := map[string]bool{}
		for _, k := range kr.keys {
			have[k.KID] = true
		}
		for _, k := range disk {
			if !have[k.KID] {
				kr.keys = append(kr.keys, k)
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	b, err := json.MarshalIndent(fileFormat{Version: 1, Keys: kr.keys}, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".keyring-*.tmp") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), kr.path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync() // not supported on every system: best effort
		d.Close()
	}
	kr.Loose = false
	return nil
}

// lockFile takes an exclusive lock by creating path; a lock older than
// two minutes is from a process that died and is taken over.
func lockFile(path string) (func(), error) {
	deadline := time.Now().Add(30 * time.Second)
	for {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			f.Close()
			return func() { os.Remove(path) }, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		if fi, err := os.Stat(path); err == nil && time.Since(fi.ModTime()) > 2*time.Minute {
			os.Remove(path)
			continue
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("keyring: %s is locked by another command; remove it if none is running", path)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// KIDFor derives a stable key ID from the scheme and public key.
func KIDFor(scheme string, pub []byte) string {
	h := sha256.New()
	h.Write([]byte(scheme))
	h.Write([]byte{0})
	h.Write(pub)
	return "rk_" + hex.EncodeToString(h.Sum(nil))[:16]
}

// publicFor derives the public key for any supported scheme (KEM or signature).
func publicFor(scheme string, priv []byte) ([]byte, error) {
	if s, err := kem.Lookup(scheme); err == nil {
		return s.PublicKey(priv)
	}
	s, err := sig.Lookup(scheme)
	if err != nil {
		return nil, fmt.Errorf("keyring: unknown scheme %q", scheme)
	}
	return s.PublicKey(priv)
}

// IsSigning reports whether scheme is a signature scheme.
func IsSigning(scheme string) bool { _, err := sig.Lookup(scheme); return err == nil }

func check(k Key) error {
	if s, err := kem.Lookup(k.Scheme); err == nil {
		if len(k.Public) != s.PublicKeySize() {
			return fmt.Errorf("keyring: key %s has a bad public key", k.KID)
		}
		// A trial encapsulation checks the key the way encryption will use
		// it (canonical X25519, a P-256 point on the curve, a valid ML-KEM
		// key), so a key nobody could decrypt for is refused when added.
		if _, _, err := s.Encapsulate(rand.Reader, k.Public); err != nil {
			return fmt.Errorf("keyring: key %s has a bad public key: %v", k.KID, err)
		}
	} else if !IsSigning(k.Scheme) {
		return fmt.Errorf("keyring: unknown scheme %q", k.Scheme)
	}
	if KIDFor(k.Scheme, k.Public) != k.KID {
		return fmt.Errorf("keyring: key %s: KID does not match public key", k.KID)
	}
	if len(k.Private) > 0 {
		pub, err := publicFor(k.Scheme, k.Private)
		if err != nil || string(pub) != string(k.Public) {
			return fmt.Errorf("keyring: key %s: private key does not match public key", k.KID)
		}
	}
	return nil
}

// Generate creates a new active key for scheme.
func (kr *Keyring) Generate(scheme, label string) (Key, error) {
	var pub, priv []byte
	var err error
	if s, kerr := kem.Lookup(scheme); kerr == nil {
		pub, priv, err = s.GenerateKey(rand.Reader)
	} else if ss, serr := sig.Lookup(scheme); serr == nil {
		pub, priv, err = ss.GenerateKey(rand.Reader)
	} else {
		return Key{}, fmt.Errorf("keyring: unknown scheme %q", scheme)
	}
	if err != nil {
		return Key{}, err
	}
	k := Key{
		KID: KIDFor(scheme, pub), Scheme: scheme, Label: label,
		Public: pub, Private: priv,
		Created: time.Now().UTC().Format(time.RFC3339), Status: StatusActive,
	}
	kr.mu.Lock()
	kr.keys = append(kr.keys, k)
	kr.mu.Unlock()
	return k, nil
}

// Rotate retires every active key of scheme and generates a new one.
func (kr *Keyring) Rotate(scheme, label string) (Key, error) {
	kr.mu.Lock()
	for i := range kr.keys {
		if kr.keys[i].Scheme == scheme && kr.keys[i].Status == StatusActive && len(kr.keys[i].Private) > 0 {
			kr.keys[i].Status = StatusRetired
		}
	}
	kr.mu.Unlock()
	return kr.Generate(scheme, label)
}

// Get returns the key with the given KID.
func (kr *Keyring) Get(kid string) (Key, bool) {
	kr.mu.Lock()
	defer kr.mu.Unlock()
	for _, k := range kr.keys {
		if k.KID == kid {
			return k, true
		}
	}
	return Key{}, false
}

// Keys returns a copy of all keys, newest first.
func (kr *Keyring) Keys() []Key {
	kr.mu.Lock()
	defer kr.mu.Unlock()
	out := append([]Key(nil), kr.keys...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Created > out[j].Created })
	return out
}

// Active returns the newest active key with a private part for scheme.
// ActiveSigner returns the newest active signing key of scheme.
func (kr *Keyring) ActiveSigner(scheme string) (Key, error) {
	if !IsSigning(scheme) {
		return Key{}, fmt.Errorf("keyring: %s is not a signature scheme", scheme)
	}
	return kr.Active(scheme)
}

func (kr *Keyring) Active(scheme string) (Key, error) {
	kr.mu.Lock()
	defer kr.mu.Unlock()
	for i := len(kr.keys) - 1; i >= 0; i-- {
		k := kr.keys[i]
		if k.Scheme == scheme && k.Status == StatusActive && len(k.Private) > 0 {
			return k, nil
		}
	}
	return Key{}, fmt.Errorf("keyring: no active %s key (run `rewrap keygen --scheme %s`)", scheme, scheme)
}

// Recipient returns a Wrapper encrypting to the key with kid.
func (kr *Keyring) Recipient(kid string) (rwp.Wrapper, error) {
	k, ok := kr.Get(kid)
	if !ok {
		return nil, fmt.Errorf("keyring: unknown key %q", kid)
	}
	s, err := kem.Lookup(k.Scheme)
	if err != nil {
		return nil, fmt.Errorf("keyring: key %s (%s) cannot encrypt", kid, k.Scheme)
	}
	return &rwp.KEMRecipient{Scheme: s, KID: k.KID, Public: k.Public}, nil
}

// Identities returns every private key (active and retired) as Unwrappers.
func (kr *Keyring) Identities() []rwp.Unwrapper {
	kr.mu.Lock()
	defer kr.mu.Unlock()
	var ids []rwp.Unwrapper
	for _, k := range kr.keys {
		if len(k.Private) == 0 {
			continue
		}
		s, err := kem.Lookup(k.Scheme)
		if err != nil {
			continue
		}
		ids = append(ids, &rwp.KEMIdentity{Scheme: s, KID: k.KID, Private: k.Private})
	}
	return ids
}

// ExportPublic returns the public part of a key as JSON.
func (kr *Keyring) ExportPublic(kid string) ([]byte, error) {
	k, ok := kr.Get(kid)
	if !ok {
		return nil, fmt.Errorf("keyring: unknown key %q", kid)
	}
	k.Private = nil
	return json.MarshalIndent(k, "", "  ")
}

// ImportPublic adds a public-only key exported by ExportPublic.
func (kr *Keyring) ImportPublic(b []byte) (Key, error) {
	var k Key
	if err := json.Unmarshal(b, &k); err != nil {
		return Key{}, err
	}
	k.Private = nil
	if k.Status == "" {
		k.Status = StatusActive
	}
	if err := check(k); err != nil {
		return Key{}, err
	}
	if _, exists := kr.Get(k.KID); exists {
		return k, nil
	}
	kr.mu.Lock()
	kr.keys = append(kr.keys, k)
	kr.mu.Unlock()
	return k, nil
}
