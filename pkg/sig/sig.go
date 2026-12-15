// Package sig implements hybrid post-quantum signatures (Ed25519 + ML-DSA-65,
// FIPS 204) and the RWS detached-signature envelope, including
// "re-anchoring": countersigning existing classical signatures so evidence
// that they existed survives the day RSA and ECDSA can be forged.
package sig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// Scheme is a signature scheme.
type Scheme interface {
	Name() string
	PostQuantum() bool
	GenerateKey(rand io.Reader) (pub, priv []byte, err error)
	PublicKey(priv []byte) ([]byte, error)
	Sign(priv, msg []byte) ([]byte, error)
	Verify(pub, msg, sig []byte) bool
}

// Scheme names.
const (
	NameHybrid  = "Ed25519MLDSA65"
	NameEd25519 = "Ed25519"
)

// Lookup returns a scheme by name.
func Lookup(name string) (Scheme, error) {
	switch name {
	case NameHybrid:
		return Hybrid{}, nil
	case NameEd25519:
		return Ed25519{}, nil
	}
	return nil, fmt.Errorf("sig: unknown scheme %q", name)
}

var errSize = errors.New("sig: wrong key size")

// Hybrid signs with Ed25519 and ML-DSA-65; both must verify.
//
//	private key = Ed25519 seed (32) || ML-DSA-65 seed (32)
//	public key  = Ed25519 (32)      || ML-DSA-65 (1952)
//	signature   = Ed25519 (64)      || ML-DSA-65 (3309)
//
// Both halves sign label || message, and ML-DSA uses the context string
// "rewrap/v1", so neither half can be lifted into another protocol.
type Hybrid struct{}

const hybridLabel = "rewrap/v1/sig/Ed25519MLDSA65\x00"

var mldsaCtx = []byte("rewrap/v1")

func (Hybrid) Name() string      { return NameHybrid }
func (Hybrid) PostQuantum() bool { return true }

func (Hybrid) GenerateKey(rand io.Reader) ([]byte, []byte, error) {
	priv := make([]byte, 64)
	if _, err := io.ReadFull(rand, priv); err != nil {
		return nil, nil, err
	}
	pub, err := Hybrid{}.PublicKey(priv)
	return pub, priv, err
}

func (Hybrid) keys(priv []byte) (ed25519.PrivateKey, *mldsa65.PublicKey, *mldsa65.PrivateKey, error) {
	if len(priv) != 64 {
		return nil, nil, nil, errSize
	}
	var seed [mldsa65.SeedSize]byte
	copy(seed[:], priv[32:])
	mp, ms := mldsa65.NewKeyFromSeed(&seed)
	return ed25519.NewKeyFromSeed(priv[:32]), mp, ms, nil
}

func (h Hybrid) PublicKey(priv []byte) ([]byte, error) {
	ek, mp, _, err := h.keys(priv)
	if err != nil {
		return nil, err
	}
	mb, err := mp.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return append(append([]byte{}, ek.Public().(ed25519.PublicKey)...), mb...), nil
}

func (h Hybrid) Sign(priv, msg []byte) ([]byte, error) {
	ek, _, ms, err := h.keys(priv)
	if err != nil {
		return nil, err
	}
	m := append([]byte(hybridLabel), msg...)
	ms2 := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(ms, m, mldsaCtx, true, ms2); err != nil {
		return nil, err
	}
	return append(ed25519.Sign(ek, m), ms2...), nil
}

func (Hybrid) Verify(pub, msg, sg []byte) bool {
	if len(pub) != ed25519.PublicKeySize+mldsa65.PublicKeySize || len(sg) != ed25519.SignatureSize+mldsa65.SignatureSize {
		return false
	}
	var mp mldsa65.PublicKey
	if err := mp.UnmarshalBinary(pub[ed25519.PublicKeySize:]); err != nil {
		return false
	}
	m := append([]byte(hybridLabel), msg...)
	okClassical := ed25519.Verify(pub[:ed25519.PublicKeySize], m, sg[:ed25519.SignatureSize])
	okPQ := mldsa65.Verify(&mp, m, mldsaCtx, sg[ed25519.SignatureSize:])
	return okClassical && okPQ
}

// Ed25519 is classical Ed25519 (quantum-vulnerable), for legacy material.
type Ed25519 struct{}

const edLabel = "rewrap/v1/sig/Ed25519\x00"

func (Ed25519) Name() string      { return NameEd25519 }
func (Ed25519) PostQuantum() bool { return false }
func (Ed25519) GenerateKey(rand io.Reader) ([]byte, []byte, error) {
	pub, priv, err := ed25519.GenerateKey(rand)
	if err != nil {
		return nil, nil, err
	}
	return pub, priv.Seed(), nil
}
func (Ed25519) PublicKey(priv []byte) ([]byte, error) {
	if len(priv) != ed25519.SeedSize {
		return nil, errSize
	}
	return ed25519.NewKeyFromSeed(priv).Public().(ed25519.PublicKey), nil
}
func (Ed25519) Sign(priv, msg []byte) ([]byte, error) {
	if len(priv) != ed25519.SeedSize {
		return nil, errSize
	}
	return ed25519.Sign(ed25519.NewKeyFromSeed(priv), append([]byte(edLabel), msg...)), nil
}
func (Ed25519) Verify(pub, msg, sg []byte) bool {
	return len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, append([]byte(edLabel), msg...), sg)
}

// ---------------------------------------------------------------- envelope

// Anchor records the hash of an existing (usually classical) signature or
// timestamp that this signature countersigns.
type Anchor struct {
	Name   string `json:"name"`
	SHA512 []byte `json:"sha512"`
}

// NewAnchor hashes an existing signature file.
func NewAnchor(name string, content []byte) Anchor {
	h := sha512.Sum512(content)
	return Anchor{Name: name, SHA512: h[:]}
}

// Envelope is an RWS v1 detached signature (JSON).
type Envelope struct {
	RWS     int      `json:"rws"`
	Alg     string   `json:"alg"`
	KID     string   `json:"kid,omitempty"`
	Name    string   `json:"name,omitempty"`
	Signed  string   `json:"signed"`
	SHA512  []byte   `json:"sha512"`
	Anchors []Anchor `json:"anchors,omitempty"`
	Public  []byte   `json:"public,omitempty"` // convenience only: trust comes from the keyring
	Sig     []byte   `json:"sig"`
}

// statement is the exact byte string that is signed: line-based so every
// language reproduces it without JSON canonicalization (spec/RWS-v1.md).
func (e *Envelope) statement() []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "rewrap-signature-v1\nalg:%s\nkid:%s\nname:%s\nsigned:%s\nsha512:%s\n",
		e.Alg, e.KID, e.Name, e.Signed, base64.StdEncoding.EncodeToString(e.SHA512))
	for _, a := range e.Anchors {
		fmt.Fprintf(&b, "anchor:%s:%s\n", strings.ReplaceAll(a.Name, "\n", " "), base64.StdEncoding.EncodeToString(a.SHA512))
	}
	return b.Bytes()
}

// SignRequest describes a document to sign.
type SignRequest struct {
	Scheme   Scheme
	KID      string
	Private  []byte
	Public   []byte
	Name     string
	Document io.Reader
	Anchors  []Anchor
	Time     time.Time
}

// ErrAnchorName is returned when an anchor name contains a line break. The
// signed statement is line-based, so such a name cannot be signed faithfully.
var ErrAnchorName = errors.New("sig: anchor name contains a line break")

// SignDocument hashes the document and signs the statement.
func SignDocument(r SignRequest) (*Envelope, error) {
	for _, a := range r.Anchors {
		if strings.Contains(a.Name, "\n") {
			return nil, fmt.Errorf("%w: %q", ErrAnchorName, a.Name)
		}
	}
	h := sha512.New()
	if _, err := io.Copy(h, r.Document); err != nil {
		return nil, err
	}
	t := r.Time
	if t.IsZero() {
		t = time.Now()
	}
	e := &Envelope{RWS: 1, Alg: r.Scheme.Name(), KID: r.KID, Name: strings.ReplaceAll(r.Name, "\n", " "),
		Signed: t.UTC().Format(time.RFC3339), SHA512: h.Sum(nil), Anchors: r.Anchors, Public: r.Public}
	sg, err := r.Scheme.Sign(r.Private, e.statement())
	if err != nil {
		return nil, err
	}
	e.Sig = sg
	return e, nil
}

// Marshal renders the envelope as indented JSON.
func (e *Envelope) Marshal() ([]byte, error) { return json.MarshalIndent(e, "", "  ") }

// IsEnvelope reports whether b looks like an RWS envelope.
func IsEnvelope(b []byte) bool {
	t := bytes.TrimSpace(b)
	return bytes.HasPrefix(t, []byte("{")) && bytes.Contains(t[:min(len(t), 64)], []byte(`"rws"`))
}

// ParseEnvelope parses JSON.
func ParseEnvelope(b []byte) (*Envelope, error) {
	var e Envelope
	if err := json.Unmarshal(b, &e); err != nil {
		return nil, fmt.Errorf("sig: not an RWS envelope: %w", err)
	}
	if e.RWS != 1 {
		return nil, fmt.Errorf("sig: unsupported RWS version %d", e.RWS)
	}
	return &e, nil
}

// Result is the outcome of verification.
type Result struct {
	Valid bool `json:"valid"`
	// PostQuantum is false for a classical-only algorithm (Ed25519): such a
	// signature can be forged by a quantum attacker.
	PostQuantum      bool   `json:"post_quantum"`
	Alg              string `json:"alg"`
	KID              string `json:"kid"`
	Signed           string `json:"signed"`
	AnchorsChecked   int    `json:"anchors_checked"`
	AnchorsUnchecked int    `json:"anchors_unchecked"`
	Reason           string `json:"reason,omitempty"`
}

// Verify checks the signature with a trusted public key, the document hash,
// and every anchor whose content is supplied (by anchor name).
func (e *Envelope) Verify(doc io.Reader, pub []byte, anchors map[string][]byte) (Result, error) {
	res := Result{Alg: e.Alg, KID: e.KID, Signed: e.Signed}
	s, err := Lookup(e.Alg)
	if err != nil {
		return res, err
	}
	res.PostQuantum = s.PostQuantum()
	// The statement writes a newline in a name as a space, so "a b" and
	// "a\nb" sign the same line. Rewrap never signs a name with a line break,
	// so one here means the envelope was edited after signing: without this
	// check a renamed anchor would merely be "not found" and still verify.
	if strings.Contains(e.Name, "\n") {
		res.Reason = "the envelope was altered: the document name contains a line break"
		return res, nil
	}
	for _, a := range e.Anchors {
		if strings.Contains(a.Name, "\n") {
			res.Reason = fmt.Sprintf("the envelope was altered: anchor name %q contains a line break", a.Name)
			return res, nil
		}
	}
	if !s.Verify(pub, e.statement(), e.Sig) {
		res.Reason = "signature does not verify"
		return res, nil
	}
	h := sha512.New()
	if _, err := io.Copy(h, doc); err != nil {
		return res, err
	}
	if !bytes.Equal(h.Sum(nil), e.SHA512) {
		res.Reason = "document has changed"
		return res, nil
	}
	for _, a := range e.Anchors {
		content, ok := anchors[a.Name]
		if !ok {
			res.AnchorsUnchecked++
			continue
		}
		if !bytes.Equal(NewAnchor(a.Name, content).SHA512, a.SHA512) {
			res.Reason = fmt.Sprintf("anchored signature %s has changed", a.Name)
			return res, nil
		}
		res.AnchorsChecked++
	}
	res.Valid = true
	return res, nil
}
