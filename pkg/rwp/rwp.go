// Package rwp implements the Rewrap ciphertext format (RWP v1).
//
// Layout (see spec/RWP-v1.md for the normative description):
//
//	magic       4 bytes  "RWP" 0x01
//	header_len  4 bytes  big-endian length of the JSON header
//	header      JSON     policy, AEAD, chunk size, salt, recipients, metadata
//	header_mac 32 bytes  HMAC-SHA256 over magic||header_len||header
//	payload     STREAM   chunked AES-256-GCM
//
// The payload is encrypted with a key derived from a random per-object data
// key (DEK). Each recipient carries the DEK wrapped for one key. Because the
// payload key depends only on the DEK and the salt, the recipient list (and
// the policy) can be replaced without touching the payload: that is what
// makes upgrades cheap ("rewrap").
package rwp

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/fips140"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"
)

// Format constants.
const (
	Version          = 1
	AEADAES256GCM    = "AES-256-GCM"
	DefaultChunkSize = 64 * 1024
	MaxChunkSize     = 16 * 1024 * 1024
	MinChunkSize     = 16
	MaxHeaderSize    = 1 << 20
	tagSize          = 16
	macSize          = 32
	saltSize         = 16
	dekSize          = 32
	prefixSize       = 8 // magic + header_len
)

var magic = []byte{'R', 'W', 'P', 0x01}

// Errors returned by this package.
var (
	ErrNotRWP     = errors.New("rwp: not an RWP v1 file")
	ErrNoIdentity = errors.New("rwp: no identity can unwrap this file")
	ErrNotForMe   = errors.New("rwp: recipient is not for this identity")
	ErrHeaderMAC  = errors.New("rwp: header authentication failed")
	ErrPayload    = errors.New("rwp: payload authentication failed")
	ErrTruncated  = errors.New("rwp: payload truncated or extended")
)

// Recipient is one wrapped copy of the data key.
type Recipient struct {
	Type    string `json:"type"`
	KID     string `json:"kid,omitempty"`
	Enc     []byte `json:"enc,omitempty"`
	Wrapped []byte `json:"wrapped"`
}

// Header is the authenticated, unencrypted RWP header.
type Header struct {
	Version    int               `json:"v"`
	Policy     string            `json:"policy"`
	AEAD       string            `json:"aead"`
	ChunkSize  int               `json:"chunk"`
	Salt       []byte            `json:"salt"`
	Created    string            `json:"created,omitempty"`
	Recipients []Recipient       `json:"recipients"`
	Meta       map[string]string `json:"meta,omitempty"`
}

// Wrapper wraps a data key for one recipient.
type Wrapper interface {
	Wrap(dek []byte) (Recipient, error)
}

// Unwrapper recovers a data key from a recipient. It returns ErrNotForMe
// when the recipient belongs to another key.
type Unwrapper interface {
	Unwrap(r Recipient) ([]byte, error)
}

// EncryptOptions configures Encrypt.
type EncryptOptions struct {
	Policy     string
	Recipients []Wrapper
	Meta       map[string]string
	ChunkSize  int // 0 means DefaultChunkSize
}

// RewrapOptions configures Rewrap.
type RewrapOptions struct {
	Policy     string
	Recipients []Wrapper
	// Meta replaces the metadata; nil keeps the original.
	Meta map[string]string
}

// IsRWP reports whether b starts with the RWP v1 magic.
func IsRWP(b []byte) bool { return len(b) >= len(magic) && bytes.Equal(b[:len(magic)], magic) }

// ErrFIPSOnly is returned in strict FIPS 140-3 mode (GODEBUG=fips140=only).
// RWP v1 encrypts with AES-GCM under nonces it chooses itself (a counter for
// the payload, a fixed nonce under a single-use key for each wrapped key);
// strict mode allows only nonces the module generates, so Go would refuse
// (by panicking) every RWP encryption and decryption.
var ErrFIPSOnly = errors.New("rwp: GODEBUG=fips140=only is not supported: RWP v1 uses AES-GCM with nonces the Go module does not generate itself, which strict mode refuses; use GODEBUG=fips140=on")

func checkFIPS() error {
	if fips140.Enforced() {
		return ErrFIPSOnly
	}
	return nil
}

// Encrypt reads plaintext from src and writes an RWP file to dst.
func Encrypt(dst io.Writer, src io.Reader, opts EncryptOptions) error {
	if err := checkFIPS(); err != nil {
		return err
	}
	if len(opts.Recipients) == 0 {
		return errors.New("rwp: at least one recipient is required")
	}
	chunk := opts.ChunkSize
	if chunk == 0 {
		chunk = DefaultChunkSize
	}
	if chunk < MinChunkSize || chunk > MaxChunkSize {
		return fmt.Errorf("rwp: chunk size %d out of range", chunk)
	}
	dek := make([]byte, dekSize)
	salt := make([]byte, saltSize)
	if _, err := rand.Read(dek); err != nil {
		return err
	}
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	h := &Header{
		Version:   Version,
		Policy:    opts.Policy,
		AEAD:      AEADAES256GCM,
		ChunkSize: chunk,
		Salt:      salt,
		Created:   time.Now().UTC().Format(time.RFC3339),
		Meta:      opts.Meta,
	}
	if err := wrapAll(h, dek, opts.Recipients); err != nil {
		return err
	}
	if err := writeHeader(dst, h, dek); err != nil {
		return err
	}
	return sealStream(dst, src, dek, salt, chunk)
}

// Decrypt authenticates and decrypts an RWP file. Plaintext is written to dst
// chunk by chunk; on error, plaintext already written must be discarded.
func Decrypt(dst io.Writer, src io.Reader, ids ...Unwrapper) (*Header, error) {
	br := bufio.NewReader(src)
	h, dek, err := openHeader(br, ids)
	if err != nil {
		return h, err
	}
	return h, openStream(dst, br, dek, h.Salt, h.ChunkSize)
}

// ReadHeader parses the header without any key. The header is NOT
// authenticated: use it for inventory only, never for security decisions.
func ReadHeader(src io.Reader) (*Header, error) {
	h, _, _, err := readRawHeader(src)
	return h, err
}

// HeaderLength returns the byte offset at which the payload starts.
func HeaderLength(b []byte) (int, error) {
	if len(b) < prefixSize || !IsRWP(b) {
		return 0, ErrNotRWP
	}
	n := int(binary.BigEndian.Uint32(b[4:8]))
	if n > MaxHeaderSize || len(b) < prefixSize+n+macSize {
		return 0, ErrNotRWP
	}
	return prefixSize + n + macSize, nil
}

// Rewrap replaces the recipients (and policy) of an RWP file without
// re-encrypting the payload. The input header is authenticated first; the
// payload is copied unchanged.
func Rewrap(dst io.Writer, src io.Reader, ids []Unwrapper, opts RewrapOptions) error {
	if len(opts.Recipients) == 0 {
		return errors.New("rwp: at least one recipient is required")
	}
	br := bufio.NewReader(src)
	old, dek, err := openHeader(br, ids)
	if err != nil {
		return err
	}
	h := *old
	h.Policy = opts.Policy
	h.Recipients = nil
	if opts.Meta != nil {
		h.Meta = opts.Meta
	}
	if err := wrapAll(&h, dek, opts.Recipients); err != nil {
		return err
	}
	if err := writeHeader(dst, &h, dek); err != nil {
		return err
	}
	_, err = io.Copy(dst, br)
	return err
}

// UnwrapDEK authenticates the header and returns it together with the data
// key. It is exported for key-management integrations and tests; callers
// must zero the key when done.
func UnwrapDEK(src io.Reader, ids ...Unwrapper) (*Header, []byte, error) {
	return openHeader(bufio.NewReader(src), ids)
}

// ---------------------------------------------------------------- header

func wrapAll(h *Header, dek []byte, ws []Wrapper) error {
	for _, w := range ws {
		r, err := w.Wrap(dek)
		if err != nil {
			return fmt.Errorf("rwp: wrap: %w", err)
		}
		h.Recipients = append(h.Recipients, r)
	}
	return nil
}

func writeHeader(dst io.Writer, h *Header, dek []byte) error {
	js, err := json.Marshal(h)
	if err != nil {
		return err
	}
	if len(js) > MaxHeaderSize {
		return errors.New("rwp: header too large")
	}
	var buf bytes.Buffer
	buf.Write(magic)
	binary.Write(&buf, binary.BigEndian, uint32(len(js)))
	buf.Write(js)
	buf.Write(headerMAC(dek, h.Salt, buf.Bytes()))
	_, err = dst.Write(buf.Bytes())
	return err
}

func readRawHeader(src io.Reader) (*Header, []byte, []byte, error) {
	prefix := make([]byte, prefixSize)
	if _, err := io.ReadFull(src, prefix); err != nil || !IsRWP(prefix) {
		return nil, nil, nil, ErrNotRWP
	}
	n := binary.BigEndian.Uint32(prefix[4:])
	if n == 0 || n > MaxHeaderSize {
		return nil, nil, nil, ErrNotRWP
	}
	js := make([]byte, n)
	if _, err := io.ReadFull(src, js); err != nil {
		return nil, nil, nil, ErrNotRWP
	}
	mac := make([]byte, macSize)
	if _, err := io.ReadFull(src, mac); err != nil {
		return nil, nil, nil, ErrNotRWP
	}
	// Go matches JSON keys without regard to case and keeps the last of
	// duplicates; another reader may not. A header that two parsers could
	// read differently is refused.
	if err := uniqueKeys(js); err != nil {
		return nil, nil, nil, fmt.Errorf("%w: bad header: %v", ErrNotRWP, err)
	}
	var h Header
	if err := json.Unmarshal(js, &h); err != nil {
		return nil, nil, nil, fmt.Errorf("%w: bad header: %v", ErrNotRWP, err)
	}
	if err := validate(&h); err != nil {
		return nil, nil, nil, err
	}
	return &h, append(prefix, js...), mac, nil
}

func validate(h *Header) error {
	switch {
	case h.Version != Version:
		return fmt.Errorf("rwp: unsupported version %d", h.Version)
	case h.AEAD != AEADAES256GCM:
		return fmt.Errorf("rwp: unsupported AEAD %q", h.AEAD)
	case h.ChunkSize < MinChunkSize || h.ChunkSize > MaxChunkSize:
		return fmt.Errorf("rwp: invalid chunk size %d", h.ChunkSize)
	case len(h.Salt) != saltSize:
		return errors.New("rwp: invalid salt")
	case len(h.Recipients) == 0:
		return errors.New("rwp: no recipients")
	case len(h.Recipients) > MaxRecipients:
		return fmt.Errorf("rwp: %d recipients (at most %d)", len(h.Recipients), MaxRecipients)
	case len(h.Meta) > MaxMeta:
		return fmt.Errorf("rwp: %d metadata entries (at most %d)", len(h.Meta), MaxMeta)
	}
	return nil
}

// Limits on what a header may hold, so a hostile file cannot make a reader
// try thousands of key unwraps.
const (
	MaxRecipients = 1024
	MaxMeta       = 256
)

// foldKey folds a member name the way encoding/json matches names to
// fields (each rune to the smallest of its simple fold set), then lower-
// cases it, so ordinary keys fold to their lower case.
func foldKey(k string) string {
	var b strings.Builder
	for _, r := range k {
		for {
			r2 := unicode.SimpleFold(r)
			if r2 <= r {
				r = r2
				break
			}
			r = r2
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}

// uniqueKeys refuses JSON with two keys in one object that differ at most
// in letter case.
func uniqueKeys(js []byte) error {
	dec := json.NewDecoder(bytes.NewReader(js))
	var walk func() error
	walk = func() error {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		d, ok := t.(json.Delim)
		if !ok {
			return nil
		}
		switch d {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				k, err := dec.Token()
				if err != nil {
					return err
				}
				// Go's decoder matches member names to fields under Unicode
				// case folding ("recipientſ" fills Recipients); a reader that
				// matches names exactly ignores it (QA CRYPTO-1). Keys are
				// compared folded as Go folds them, and a key that folding
				// turns into something lower-casing does not is refused.
				key := foldKey(k.(string))
				if key != strings.ToLower(k.(string)) {
					return fmt.Errorf("key %q is read differently by different JSON readers", k)
				}
				if seen[key] {
					return fmt.Errorf("duplicate key %q", k)
				}
				seen[key] = true
				if err := walk(); err != nil {
					return err
				}
			}
		case '[':
			for dec.More() {
				if err := walk(); err != nil {
					return err
				}
			}
		}
		_, err = dec.Token() // the closing delimiter
		return err
	}
	return walk()
}

func openHeader(src io.Reader, ids []Unwrapper) (*Header, []byte, error) {
	if err := checkFIPS(); err != nil {
		return nil, nil, err
	}
	h, authed, mac, err := readRawHeader(src)
	if err != nil {
		return nil, nil, err
	}
	var transient error
	for _, r := range h.Recipients {
		for _, id := range ids {
			dek, err := id.Unwrap(r)
			if err != nil {
				if !errors.Is(err, ErrNotForMe) && transient == nil {
					transient = err // e.g. KMS throttling: report it, not "no key"
				}
				continue
			}
			if !hmac.Equal(mac, headerMAC(dek, h.Salt, authed)) {
				return h, nil, ErrHeaderMAC
			}
			return h, dek, nil
		}
	}
	if transient != nil {
		return h, nil, fmt.Errorf("rwp: unwrapping the data key failed: %w", transient)
	}
	return h, nil, ErrNoIdentity
}

func headerMAC(dek, salt, authed []byte) []byte {
	k := derive(dek, salt, "rewrap/v1/header")
	m := hmac.New(sha256.New, k)
	m.Write(authed)
	return m.Sum(nil)
}

func derive(dek, salt []byte, info string) []byte {
	k, err := hkdf.Key(sha256.New, dek, salt, info, 32)
	if err != nil {
		panic(err) // only fails for absurd lengths
	}
	return k
}

// ---------------------------------------------------------------- payload

func newAEAD(key []byte) cipher.AEAD {
	b, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	a, err := cipher.NewGCM(b)
	if err != nil {
		panic(err)
	}
	return a
}

// nonce = 11-byte big-endian chunk counter || last-chunk flag.
func chunkNonce(counter uint64, last bool) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint64(n[3:11], counter)
	if last {
		n[11] = 1
	}
	return n
}

func sealStream(dst io.Writer, src io.Reader, dek, salt []byte, chunk int) error {
	aead := newAEAD(derive(dek, salt, "rewrap/v1/payload"))
	br := bufio.NewReaderSize(src, chunk+1)
	buf := make([]byte, chunk)
	out := make([]byte, 0, chunk+tagSize)
	for counter := uint64(0); ; counter++ {
		n, err := io.ReadFull(br, buf)
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return err
		}
		last := n < chunk
		if !last {
			if _, perr := br.Peek(1); perr == io.EOF {
				last = true
			} else if perr != nil {
				return perr
			}
		}
		out = aead.Seal(out[:0], chunkNonce(counter, last), buf[:n], nil)
		if _, err := dst.Write(out); err != nil {
			return err
		}
		if last {
			return nil
		}
	}
}

func openStream(dst io.Writer, br *bufio.Reader, dek, salt []byte, chunk int) error {
	aead := newAEAD(derive(dek, salt, "rewrap/v1/payload"))
	buf := make([]byte, chunk+tagSize)
	out := make([]byte, 0, chunk)
	for counter := uint64(0); ; counter++ {
		n, err := io.ReadFull(br, buf)
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return err
		}
		last := n < len(buf)
		if !last {
			if _, perr := br.Peek(1); perr == io.EOF {
				last = true
			} else if perr != nil {
				return perr
			}
		}
		if n < tagSize {
			return ErrTruncated
		}
		if last && n == tagSize && counter > 0 {
			// An empty final chunk is only valid for an empty payload.
			return ErrTruncated
		}
		out, err = aead.Open(out[:0], chunkNonce(counter, last), buf[:n], nil)
		if err != nil {
			// Covers tampering, reordering, and truncation/extension (the
			// last-chunk flag is part of the nonce).
			return ErrPayload
		}
		if _, err := dst.Write(out); err != nil {
			return err
		}
		if last {
			return nil
		}
	}
}
