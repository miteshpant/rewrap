// Package cmsx decrypts CMS (S/MIME) enveloped data encrypted to classical
// keys and re-encrypts it to ML-KEM recipients (RFC 9629 KEMRecipientInfo,
// ML-KEM in CMS), the form OpenSSL 3.6+ reads and writes.
//
// Reading: EnvelopedData and AuthEnvelopedData; recipients by RSA key
// transport (PKCS #1 v1.5 and OAEP), ECDH key agreement (P-256, P-384,
// P-521 with the X9.63 KDF and AES key wrap) and ML-KEM; content in
// AES-CBC, AES-GCM or 3DES-CBC. Input may be DER (or BER, as streamed),
// PEM, or an S/MIME message.
//
// Writing: AuthEnvelopedData with AES-256-GCM, one KEMRecipientInfo per
// recipient: ML-KEM-768 or ML-KEM-1024, HKDF-SHA256, AES-256 key wrap. The
// output keeps the input's encoding (DER, PEM or S/MIME).
package cmsx

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/ecdsa"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"strings"
)

// MaxSize bounds the messages read: CMS is decrypted in memory.
const MaxSize = 1 << 30

// OIDs.
var (
	oidData             = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidEnvelopedData    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 3}
	oidAuthEnvelopedDat = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 23}
	oidORIKEM           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 13, 3}
	oidMLKEM768         = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}
	oidMLKEM1024        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 3}
	oidHKDFSHA256       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 3, 28}
	oidHKDFSHA384       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 3, 29}
	oidHKDFSHA512       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 3, 30}
	oidAES128Wrap       = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 5}
	oidAES192Wrap       = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 25}
	oidAES256Wrap       = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 45}
	oid3DESWrap         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 3, 6}
	oidAES128CBC        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}
	oidAES192CBC        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 22}
	oidAES256CBC        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
	oidAES128GCM        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 6}
	oidAES192GCM        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 26}
	oidAES256GCM        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 46}
	oidDESEDE3CBC       = asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 7}
	oidRSA              = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidRSAOAEP          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 7}
	oidSHA1             = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidSHA256           = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384           = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512           = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	oidSHA224           = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 4}
)

// ecdhKDFs maps dhSinglePass-stdDH-*kdf-scheme OIDs to their hash.
var ecdhKDFs = map[string]func() hash.Hash{
	"1.3.133.16.840.63.0.2": sha1.New,
	"1.3.132.1.11.0":        sha256.New224,
	"1.3.132.1.11.1":        sha256.New,
	"1.3.132.1.11.2":        sha512.New384,
	"1.3.132.1.11.3":        sha512.New,
}

// Encoding is how a message was stored.
type Encoding int

// Encodings.
const (
	DER Encoding = iota
	PEM
	SMIME
)

type algID struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,tag:0"`
}

type envelopedData struct {
	Version        int
	OriginatorInfo asn1.RawValue   `asn1:"optional,tag:0"`
	RecipientInfos []asn1.RawValue `asn1:"set"`
	Content        encryptedContentInfo
	Unprotected    asn1.RawValue `asn1:"optional,tag:1"`
}

type authEnvelopedData struct {
	Version        int
	OriginatorInfo asn1.RawValue   `asn1:"optional,tag:0"`
	RecipientInfos []asn1.RawValue `asn1:"set"`
	Content        encryptedContentInfo
	AuthAttrs      asn1.RawValue `asn1:"optional,tag:1"`
	MAC            []byte
	UnauthAttrs    asn1.RawValue `asn1:"optional,tag:2"`
}

type encryptedContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Algorithm   algID
	Encrypted   asn1.RawValue `asn1:"optional,tag:0"` // [0] IMPLICIT OCTET STRING, constructed when streamed
}

// bytes returns the encrypted content, joining the pieces of a
// constructed (streamed) encoding.
func (e encryptedContentInfo) bytes() ([]byte, error) {
	if !e.Encrypted.IsCompound {
		return e.Encrypted.Bytes, nil
	}
	return concatPieces(e.Encrypted.Bytes)
}

type gcmParams struct {
	Nonce  []byte
	ICVLen int `asn1:"default:12,optional"`
}

type keyTransRecipient struct {
	Version      int
	RID          asn1.RawValue
	Algorithm    algID
	EncryptedKey []byte
}

type kemRecipient struct {
	Version      int
	RID          asn1.RawValue
	KEM          algID
	KEMCT        []byte
	KDF          algID
	KEKLength    int
	UKM          []byte `asn1:"optional,explicit,tag:0"`
	Wrap         algID
	EncryptedKey []byte
}

type kemOtherInfo struct {
	Wrap      algID
	KEKLength int
	UKM       []byte `asn1:"optional,explicit,tag:0"`
}

type otherRecipient struct {
	Type  asn1.ObjectIdentifier
	Value asn1.RawValue
}

type keyAgreeRecipient struct {
	Version    int
	Originator asn1.RawValue `asn1:"explicit,tag:0"`
	UKM        []byte        `asn1:"optional,explicit,tag:1"`
	Algorithm  algID
	Keys       []recipientEncryptedKey
}

type recipientEncryptedKey struct {
	RID          asn1.RawValue
	EncryptedKey []byte
}

type originatorPublicKey struct {
	Algorithm algID
	PublicKey asn1.BitString
}

type eccSharedInfo struct {
	KeyInfo   algID
	EntityU   []byte `asn1:"optional,explicit,tag:0"`
	SuppPubIn []byte `asn1:"explicit,tag:2"`
}

type issuerAndSerial struct {
	Issuer asn1.RawValue
	Serial *big.Int
}

// Message is a parsed enveloped message.
type Message struct {
	Encoding Encoding
	header   string // S/MIME headers, PEM label
	eol      string
	auth     bool
	env      envelopedData
	aenv     authEnvelopedData
}

// Recipients summarizes recipient types: "RSA", "ECDH", "ML-KEM-768", ...
func (m *Message) Recipients() []string {
	var out []string
	for _, ri := range m.recipientInfos() {
		out = append(out, recipientKind(ri))
	}
	return out
}

func (m *Message) recipientInfos() []asn1.RawValue {
	if m.auth {
		return m.aenv.RecipientInfos
	}
	return m.env.RecipientInfos
}

func recipientKind(ri asn1.RawValue) string {
	switch {
	case ri.Class == asn1.ClassUniversal && ri.Tag == asn1.TagSequence:
		var k keyTransRecipient
		if _, err := asn1.Unmarshal(ri.FullBytes, &k); err == nil && k.Algorithm.Algorithm.Equal(oidRSAOAEP) {
			return "RSA-OAEP"
		}
		return "RSA"
	case ri.Class == asn1.ClassContextSpecific && ri.Tag == 1:
		return "ECDH"
	case ri.Class == asn1.ClassContextSpecific && ri.Tag == 2:
		return "KEK"
	case ri.Class == asn1.ClassContextSpecific && ri.Tag == 3:
		return "password"
	case ri.Class == asn1.ClassContextSpecific && ri.Tag == 4:
		var o otherRecipient
		if _, err := asn1.UnmarshalWithParams(ri.FullBytes, &o, "tag:4"); err == nil && o.Type.Equal(oidORIKEM) {
			var k kemRecipient
			if _, err := asn1.Unmarshal(o.Value.FullBytes, &k); err == nil {
				switch {
				case k.KEM.Algorithm.Equal(oidMLKEM768):
					return "ML-KEM-768"
				case k.KEM.Algorithm.Equal(oidMLKEM1024):
					return "ML-KEM-1024"
				}
			}
		}
		return "other"
	}
	return "unknown"
}

// PostQuantum reports whether every recipient is ML-KEM.
func (m *Message) PostQuantum() bool {
	ris := m.Recipients()
	if len(ris) == 0 {
		return false
	}
	for _, r := range ris {
		if !strings.HasPrefix(r, "ML-KEM") {
			return false
		}
	}
	return true
}

// Parse reads an enveloped message in DER/BER, PEM or S/MIME form.
func Parse(data []byte) (*Message, error) {
	if len(data) > MaxSize {
		return nil, fmt.Errorf("cms: message larger than %d bytes", MaxSize)
	}
	m := &Message{eol: "\n"}
	der := data
	trim := bytes.TrimLeft(data, " \t\r\n")
	switch {
	case bytes.HasPrefix(trim, []byte("-----BEGIN ")):
		b, rest := pem.Decode(trim)
		if b == nil {
			return nil, errors.New("cms: bad PEM")
		}
		if len(bytes.TrimSpace(rest)) > 0 {
			// Re-encoding would keep only the first block.
			return nil, errors.New("cms: the file holds more than the message (more PEM blocks or other text): not changed")
		}
		m.Encoding, m.header, der = PEM, b.Type, b.Bytes
	case len(trim) > 0 && trim[0] != 0x30:
		hdr, body, eol, ok := splitMIME(data)
		if !ok || !strings.Contains(strings.ToLower(hdr), "pkcs7-mime") {
			return nil, errors.New("cms: not DER, PEM or an S/MIME message")
		}
		dec, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(body)), ""))
		if err != nil {
			return nil, fmt.Errorf("cms: S/MIME body: %w", err)
		}
		m.Encoding, m.header, m.eol, der = SMIME, hdr, eol, dec
	}
	der, err := toDER(der)
	if err != nil {
		return nil, err
	}
	var ci contentInfo
	if rest, err := asn1.Unmarshal(der, &ci); err != nil {
		return nil, fmt.Errorf("cms: %w", err)
	} else if len(rest) > 0 {
		return nil, errors.New("cms: trailing data")
	}
	switch {
	case ci.ContentType.Equal(oidEnvelopedData):
		if _, err := asn1.Unmarshal(ci.Content.Bytes, &m.env); err != nil {
			return nil, fmt.Errorf("cms: EnvelopedData: %w", err)
		}
	case ci.ContentType.Equal(oidAuthEnvelopedDat):
		m.auth = true
		if _, err := asn1.Unmarshal(ci.Content.Bytes, &m.aenv); err != nil {
			return nil, fmt.Errorf("cms: AuthEnvelopedData: %w", err)
		}
	default:
		return nil, fmt.Errorf("cms: content type %v is not enveloped data", ci.ContentType)
	}
	return m, nil
}

// splitMIME splits headers from body at the first blank line.
func splitMIME(data []byte) (hdr string, body []byte, eol string, ok bool) {
	if i := bytes.Index(data, []byte("\r\n\r\n")); i >= 0 {
		return string(data[:i]), data[i+4:], "\r\n", true
	}
	if i := bytes.Index(data, []byte("\n\n")); i >= 0 {
		return string(data[:i]), data[i+2:], "\n", true
	}
	return "", nil, "", false
}

// ---------------------------------------------------------------- keys

// KEMKey is an ML-KEM private key.
type KEMKey struct {
	k768  *mlkem.DecapsulationKey768
	k1024 *mlkem.DecapsulationKey1024
}

// Recipient is an ML-KEM public key to encrypt to.
type Recipient struct {
	k768  *mlkem.EncapsulationKey768
	k1024 *mlkem.EncapsulationKey1024
	rid   asn1.RawValue
}

// ID identifies the recipient's key: two recipients with the same ID are
// the same key.
func (r Recipient) ID() string {
	if r.k1024 != nil {
		return fmt.Sprintf("%x", r.k1024.Bytes())
	}
	if r.k768 != nil {
		return fmt.Sprintf("%x", r.k768.Bytes())
	}
	return ""
}

// Name is ML-KEM-768 or ML-KEM-1024.
func (r Recipient) Name() string {
	if r.k1024 != nil {
		return "ML-KEM-1024"
	}
	return "ML-KEM-768"
}

type spki struct {
	Algorithm algID
	PublicKey asn1.BitString
}

type pkcs8 struct {
	Version    int
	Algorithm  algID
	PrivateKey []byte
}

// ParsePrivateKeys reads PEM private keys: RSA and EC (PKCS #1, SEC 1 or
// PKCS #8) and ML-KEM (PKCS #8, seed or seed-and-expanded form, as
// OpenSSL writes them).
func ParsePrivateKeys(data []byte) ([]any, error) {
	var keys []any
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			break
		}
		switch b.Type {
		case "RSA PRIVATE KEY":
			k, err := x509.ParsePKCS1PrivateKey(b.Bytes)
			if err != nil {
				return nil, err
			}
			keys = append(keys, k)
		case "EC PRIVATE KEY":
			k, err := x509.ParseECPrivateKey(b.Bytes)
			if err != nil {
				return nil, err
			}
			keys = append(keys, k)
		case "PRIVATE KEY":
			var p pkcs8
			if _, err := asn1.Unmarshal(b.Bytes, &p); err == nil && (p.Algorithm.Algorithm.Equal(oidMLKEM768) || p.Algorithm.Algorithm.Equal(oidMLKEM1024)) {
				k, err := parseMLKEMPrivate(p)
				if err != nil {
					return nil, err
				}
				keys = append(keys, k)
				continue
			}
			k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
			if err != nil {
				return nil, err
			}
			keys = append(keys, k)
		case "ENCRYPTED PRIVATE KEY":
			return nil, errors.New("cms: encrypted private keys are not supported: decrypt it first (openssl pkey -in key.pem -out plain.pem)")
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("cms: no private key found (PEM)")
	}
	return keys, nil
}

func parseMLKEMPrivate(p pkcs8) (*KEMKey, error) {
	var seed []byte
	var raw asn1.RawValue
	if _, err := asn1.Unmarshal(p.PrivateKey, &raw); err != nil {
		return nil, fmt.Errorf("cms: ML-KEM private key: %w", err)
	}
	switch {
	case raw.Class == asn1.ClassContextSpecific && raw.Tag == 0: // seed [0] IMPLICIT OCTET STRING
		seed = raw.Bytes
	case raw.Class == asn1.ClassUniversal && raw.Tag == asn1.TagSequence: // both
		var both struct {
			Seed     []byte
			Expanded []byte
		}
		if _, err := asn1.Unmarshal(raw.FullBytes, &both); err != nil {
			return nil, fmt.Errorf("cms: ML-KEM private key: %w", err)
		}
		seed = both.Seed
	default:
		return nil, errors.New("cms: ML-KEM private key without its seed is not supported (export it with the seed: openssl pkey -provparam ml-kem.output_formats=seed-priv)")
	}
	if p.Algorithm.Algorithm.Equal(oidMLKEM1024) {
		k, err := mlkem.NewDecapsulationKey1024(seed)
		return &KEMKey{k1024: k}, err
	}
	k, err := mlkem.NewDecapsulationKey768(seed)
	return &KEMKey{k768: k}, err
}

// GenerateKEMKey makes an ML-KEM-768 or ML-KEM-1024 key and returns the
// private key (PKCS #8, seed form) and public key (SubjectPublicKeyInfo),
// both PEM.
func GenerateKEMKey(name string) (priv, pub []byte, err error) {
	var seed, ek []byte
	var oid asn1.ObjectIdentifier
	switch name {
	case "ML-KEM-768", "":
		k, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, nil, err
		}
		seed, ek, oid = k.Bytes(), k.EncapsulationKey().Bytes(), oidMLKEM768
	case "ML-KEM-1024":
		k, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, nil, err
		}
		seed, ek, oid = k.Bytes(), k.EncapsulationKey().Bytes(), oidMLKEM1024
	default:
		return nil, nil, fmt.Errorf("cms: unknown KEM %q (ML-KEM-768, ML-KEM-1024)", name)
	}
	inner, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: seed})
	p8, err := asn1.Marshal(pkcs8{Algorithm: algID{Algorithm: oid}, PrivateKey: inner})
	if err != nil {
		return nil, nil, err
	}
	sp, err := asn1.Marshal(spki{Algorithm: algID{Algorithm: oid}, PublicKey: asn1.BitString{Bytes: ek, BitLength: 8 * len(ek)}})
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8}), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: sp}), nil
}

// ParseRecipients reads ML-KEM recipients from PEM: public keys
// (SubjectPublicKeyInfo) or certificates. A certificate's recipient is
// named by its subject key identifier, or else issuer and serial number; a
// bare public key by the SHA-1 of the key (RFC 5280 method 1).
func ParseRecipients(data []byte) ([]Recipient, error) {
	var out []Recipient
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			break
		}
		var raw []byte
		var rid asn1.RawValue
		switch b.Type {
		case "PUBLIC KEY":
			raw = b.Bytes
		case "CERTIFICATE":
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				return nil, fmt.Errorf("cms: recipient certificate: %w", err)
			}
			raw = c.RawSubjectPublicKeyInfo
			if len(c.SubjectKeyId) > 0 {
				rid = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: c.SubjectKeyId}
			} else {
				ias, _ := asn1.Marshal(issuerAndSerial{Issuer: asn1.RawValue{FullBytes: c.RawIssuer}, Serial: c.SerialNumber})
				rid = asn1.RawValue{FullBytes: ias}
			}
		default:
			continue
		}
		var s spki
		if _, err := asn1.Unmarshal(raw, &s); err != nil {
			return nil, fmt.Errorf("cms: recipient key: %w", err)
		}
		var r Recipient
		var err error
		switch {
		case s.Algorithm.Algorithm.Equal(oidMLKEM768):
			r.k768, err = mlkem.NewEncapsulationKey768(s.PublicKey.Bytes)
		case s.Algorithm.Algorithm.Equal(oidMLKEM1024):
			r.k1024, err = mlkem.NewEncapsulationKey1024(s.PublicKey.Bytes)
		default:
			return nil, fmt.Errorf("cms: recipient key is %v, not ML-KEM-768 or ML-KEM-1024", s.Algorithm.Algorithm)
		}
		if err != nil {
			return nil, fmt.Errorf("cms: recipient key: %w", err)
		}
		if len(rid.FullBytes) == 0 && rid.Bytes == nil {
			ski := sha1.Sum(s.PublicKey.Bytes)
			rid = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: ski[:]}
		}
		r.rid = rid
		out = append(out, r)
	}
	if len(out) == 0 {
		return nil, errors.New("cms: no ML-KEM public key or certificate found (PEM)")
	}
	return out, nil
}

// ---------------------------------------------------------------- decrypt

// ErrNoKey means none of the keys given opens the message.
var ErrNoKey = errors.New("cms: none of the keys given matches a recipient")

// Decrypt returns the content and its content type.
func (m *Message) Decrypt(keys []any) ([]byte, asn1.ObjectIdentifier, error) {
	eci := m.env.Content
	if m.auth {
		eci = m.aenv.Content
	}
	var lastErr error = ErrNoKey
	for _, ri := range m.recipientInfos() {
		for _, k := range keys {
			cek, err := unwrapCEK(ri, k)
			if err != nil {
				if !errors.Is(err, errSkip) {
					lastErr = err
				}
				continue
			}
			plain, err := m.decryptContent(eci, cek)
			if err != nil {
				lastErr = err
				continue // a wrong RSA key can yield a plausible key; try others
			}
			ct := eci.ContentType
			return plain, ct, nil
		}
	}
	return nil, nil, lastErr
}

var errSkip = errors.New("not this key type")

func unwrapCEK(ri asn1.RawValue, key any) ([]byte, error) {
	switch {
	case ri.Class == asn1.ClassUniversal && ri.Tag == asn1.TagSequence:
		rk, ok := key.(*rsa.PrivateKey)
		if !ok {
			return nil, errSkip
		}
		var k keyTransRecipient
		if _, err := asn1.Unmarshal(ri.FullBytes, &k); err != nil {
			return nil, err
		}
		switch {
		case k.Algorithm.Algorithm.Equal(oidRSA):
			return rsa.DecryptPKCS1v15(nil, rk, k.EncryptedKey) // legacy CMS, read only to re-encrypt it
		case k.Algorithm.Algorithm.Equal(oidRSAOAEP):
			h, err := oaepHash(k.Algorithm.Parameters)
			if err != nil {
				return nil, err
			}
			return rsa.DecryptOAEP(h.New(), nil, rk, k.EncryptedKey, nil)
		}
		return nil, fmt.Errorf("cms: key transport %v not supported", k.Algorithm.Algorithm)
	case ri.Class == asn1.ClassContextSpecific && ri.Tag == 1:
		ek, ok := key.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errSkip
		}
		return unwrapKARI(ri, ek)
	case ri.Class == asn1.ClassContextSpecific && ri.Tag == 4:
		kk, ok := key.(*KEMKey)
		if !ok {
			return nil, errSkip
		}
		var o otherRecipient
		if _, err := asn1.UnmarshalWithParams(ri.FullBytes, &o, "tag:4"); err != nil {
			return nil, err
		}
		if !o.Type.Equal(oidORIKEM) {
			return nil, errSkip
		}
		var k kemRecipient
		if _, err := asn1.Unmarshal(o.Value.FullBytes, &k); err != nil {
			return nil, err
		}
		var ss []byte
		var err error
		switch {
		case k.KEM.Algorithm.Equal(oidMLKEM768) && kk.k768 != nil:
			ss, err = kk.k768.Decapsulate(k.KEMCT)
		case k.KEM.Algorithm.Equal(oidMLKEM1024) && kk.k1024 != nil:
			ss, err = kk.k1024.Decapsulate(k.KEMCT)
		default:
			return nil, errSkip
		}
		if err != nil {
			return nil, err
		}
		kek, err := kemKEK(ss, k.KDF, k.Wrap, k.KEKLength, k.UKM)
		if err != nil {
			return nil, err
		}
		return aesUnwrap(kek, k.EncryptedKey)
	}
	return nil, errSkip
}

func oaepHash(params asn1.RawValue) (crypto.Hash, error) {
	if len(params.FullBytes) == 0 || params.Tag == asn1.TagNull {
		return crypto.SHA1, nil
	}
	var p struct {
		Hash algID `asn1:"optional,explicit,tag:0"`
	}
	if _, err := asn1.Unmarshal(params.FullBytes, &p); err != nil {
		return 0, err
	}
	switch {
	case p.Hash.Algorithm == nil || p.Hash.Algorithm.Equal(oidSHA1):
		return crypto.SHA1, nil
	case p.Hash.Algorithm.Equal(oidSHA256):
		return crypto.SHA256, nil
	case p.Hash.Algorithm.Equal(oidSHA384):
		return crypto.SHA384, nil
	case p.Hash.Algorithm.Equal(oidSHA512):
		return crypto.SHA512, nil
	case p.Hash.Algorithm.Equal(oidSHA224):
		return crypto.SHA224, nil
	}
	return 0, fmt.Errorf("cms: OAEP hash %v not supported", p.Hash.Algorithm)
}

func unwrapKARI(ri asn1.RawValue, key *ecdsa.PrivateKey) ([]byte, error) {
	var k keyAgreeRecipient
	if _, err := asn1.UnmarshalWithParams(ri.FullBytes, &k, "tag:1"); err != nil {
		return nil, err
	}
	newHash, ok := ecdhKDFs[k.Algorithm.Algorithm.String()]
	if !ok {
		return nil, fmt.Errorf("cms: key agreement %v not supported", k.Algorithm.Algorithm)
	}
	var wrap algID
	if _, err := asn1.Unmarshal(k.Algorithm.Parameters.FullBytes, &wrap); err != nil {
		return nil, fmt.Errorf("cms: key wrap: %w", err)
	}
	keyLen, err := wrapKeyLen(wrap.Algorithm)
	if err != nil {
		return nil, err
	}
	// originator [0] EXPLICIT OriginatorIdentifierOrKey: originatorKey [1] IMPLICIT
	var opk originatorPublicKey
	if _, err := asn1.UnmarshalWithParams(k.Originator.Bytes, &opk, "tag:1"); err != nil {
		return nil, fmt.Errorf("cms: only ephemeral originator keys are supported: %w", err)
	}
	priv, err := key.ECDH()
	if err != nil {
		return nil, err
	}
	pub, err := priv.Curve().NewPublicKey(opk.PublicKey.Bytes)
	if err != nil {
		return nil, errSkip // a different curve: not this key
	}
	z, err := priv.ECDH(pub)
	if err != nil {
		return nil, err
	}
	si, err := asn1.Marshal(eccSharedInfo{KeyInfo: wrap, EntityU: k.UKM, SuppPubIn: binary.BigEndian.AppendUint32(nil, uint32(keyLen*8))})
	if err != nil {
		return nil, err
	}
	kek := x963KDF(newHash, z, si, keyLen)
	unwrap := aesUnwrap
	if wrap.Algorithm.Equal(oid3DESWrap) {
		unwrap = tripleDESUnwrap
	}
	for _, rek := range k.Keys {
		if cek, err := unwrap(kek, rek.EncryptedKey); err == nil {
			return cek, nil
		}
	}
	return nil, errors.New("cms: key agreement: key does not unwrap")
}

func x963KDF(newHash func() hash.Hash, z, info []byte, n int) []byte {
	var out []byte
	for c := uint32(1); len(out) < n; c++ {
		h := newHash()
		h.Write(z)
		h.Write(binary.BigEndian.AppendUint32(nil, c))
		h.Write(info)
		out = h.Sum(out)
	}
	return out[:n]
}

func wrapKeyLen(oid asn1.ObjectIdentifier) (int, error) {
	switch {
	case oid.Equal(oidAES128Wrap):
		return 16, nil
	case oid.Equal(oidAES192Wrap):
		return 24, nil
	case oid.Equal(oidAES256Wrap):
		return 32, nil
	case oid.Equal(oid3DESWrap):
		return 24, nil
	}
	return 0, fmt.Errorf("cms: key wrap %v not supported", oid)
}

func kemKEK(ss []byte, kdf, wrap algID, kekLen int, ukm []byte) ([]byte, error) {
	n, err := wrapKeyLen(wrap.Algorithm)
	if err != nil {
		return nil, err
	}
	if kekLen != n {
		return nil, errors.New("cms: kekLength does not match the key wrap")
	}
	var h func() hash.Hash
	switch {
	case kdf.Algorithm.Equal(oidHKDFSHA256):
		h = sha256.New
	case kdf.Algorithm.Equal(oidHKDFSHA384):
		h = sha512.New384
	case kdf.Algorithm.Equal(oidHKDFSHA512):
		h = sha512.New
	default:
		return nil, fmt.Errorf("cms: KDF %v not supported", kdf.Algorithm)
	}
	info, err := asn1.Marshal(kemOtherInfo{Wrap: algID{Algorithm: wrap.Algorithm}, KEKLength: kekLen, UKM: ukm})
	if err != nil {
		return nil, err
	}
	return hkdf.Key(h, ss, nil, string(info), kekLen)
}

func (m *Message) decryptContent(eci encryptedContentInfo, cek []byte) ([]byte, error) {
	alg := eci.Algorithm.Algorithm
	ct, err := eci.bytes()
	if err != nil {
		return nil, err
	}
	switch {
	case alg.Equal(oidAES128GCM), alg.Equal(oidAES192GCM), alg.Equal(oidAES256GCM):
		if !m.auth {
			return nil, errors.New("cms: AES-GCM outside AuthEnvelopedData")
		}
		var p gcmParams
		if _, err := asn1.Unmarshal(eci.Algorithm.Parameters.FullBytes, &p); err != nil {
			return nil, fmt.Errorf("cms: GCM parameters: %w", err)
		}
		b, err := aes.NewCipher(cek)
		if err != nil {
			return nil, err
		}
		// Go builds a GCM with a non-standard nonce or a short tag, not both.
		// Choosing one and opening with the other panicked (QA CRYPTO-2): a
		// message with both is refused instead.
		var g cipher.AEAD
		switch {
		case len(p.Nonce) == 12:
			g, err = cipher.NewGCMWithTagSize(b, p.ICVLen)
		case p.ICVLen == 16:
			g, err = cipher.NewGCMWithNonceSize(b, len(p.Nonce))
		default:
			err = fmt.Errorf("cms: AES-GCM with a %d-byte nonce and a %d-byte tag is not supported", len(p.Nonce), p.ICVLen)
		}
		if err != nil {
			return nil, err
		}
		if g.NonceSize() != len(p.Nonce) {
			return nil, fmt.Errorf("cms: AES-GCM nonce of %d bytes", len(p.Nonce))
		}
		var aad []byte
		if len(m.aenv.AuthAttrs.FullBytes) > 0 {
			aad = append([]byte{0x31}, m.aenv.AuthAttrs.FullBytes[1:]...) // authenticated as a SET
			if err := checkContentTypeAttr(m.aenv.AuthAttrs.Bytes, eci.ContentType); err != nil {
				return nil, err
			}
		}
		return g.Open(nil, p.Nonce, append(append([]byte{}, ct...), m.aenv.MAC...), aad)
	case alg.Equal(oidAES128CBC), alg.Equal(oidAES192CBC), alg.Equal(oidAES256CBC), alg.Equal(oidDESEDE3CBC):
		var iv []byte
		if _, err := asn1.Unmarshal(eci.Algorithm.Parameters.FullBytes, &iv); err != nil {
			return nil, fmt.Errorf("cms: IV: %w", err)
		}
		var b cipher.Block
		var err error
		if alg.Equal(oidDESEDE3CBC) {
			b, err = des.NewTripleDESCipher(cek) // legacy CMS, read only to re-encrypt it
		} else {
			b, err = aes.NewCipher(cek)
		}
		if err != nil {
			return nil, err
		}
		if len(iv) != b.BlockSize() || len(ct)%b.BlockSize() != 0 || len(ct) == 0 {
			return nil, errors.New("cms: bad CBC length")
		}
		out := make([]byte, len(ct))
		cipher.NewCBCDecrypter(b, iv).CryptBlocks(out, ct)
		pad := int(out[len(out)-1])
		if pad == 0 || pad > b.BlockSize() || subtle.ConstantTimeCompare(out[len(out)-pad:], bytes.Repeat([]byte{byte(pad)}, pad)) != 1 {
			return nil, errors.New("cms: bad padding (wrong key?)")
		}
		return out[:len(out)-pad], nil
	}
	return nil, fmt.Errorf("cms: content encryption %v not supported", alg)
}

// ---------------------------------------------------------------- encrypt

// Options configures EncryptWith and UpgradeWith.
type Options struct {
	// AuthAttrs writes the authenticated attributes RFC 5083 §2.1 requires
	// when the content type is not id-data (for example a signed message
	// inside): a content-type attribute, covered by the GCM tag, so the
	// content type cannot be changed unnoticed. OpenSSL (3.6) cannot parse
	// AuthEnvelopedData with authAttrs and refuses the whole message, so
	// this is off by default; turn it on when the readers are not OpenSSL.
	AuthAttrs bool
}

// Encrypt builds AuthEnvelopedData (AES-256-GCM) for the ML-KEM recipients
// and returns its DER ContentInfo, readable by OpenSSL 3.6+. It writes no
// authenticated attributes; see Options.AuthAttrs.
func Encrypt(content []byte, contentType asn1.ObjectIdentifier, recipients []Recipient) ([]byte, error) {
	return EncryptWith(content, contentType, recipients, Options{})
}

// EncryptWith is Encrypt with options.
func EncryptWith(content []byte, contentType asn1.ObjectIdentifier, recipients []Recipient, o Options) ([]byte, error) {
	if len(recipients) == 0 {
		return nil, errors.New("cms: no recipients")
	}
	if contentType == nil {
		contentType = oidData
	}
	cek := make([]byte, 32)
	nonce := make([]byte, 12)
	rand.Read(cek)
	rand.Read(nonce)
	wrap := algID{Algorithm: oidAES256Wrap}
	var ris []asn1.RawValue
	for _, r := range recipients {
		var ss, ct []byte
		var kemOID asn1.ObjectIdentifier
		if r.k1024 != nil {
			ss, ct = r.k1024.Encapsulate()
			kemOID = oidMLKEM1024
		} else {
			ss, ct = r.k768.Encapsulate()
			kemOID = oidMLKEM768
		}
		kek, err := kemKEK(ss, algID{Algorithm: oidHKDFSHA256}, wrap, 32, nil)
		if err != nil {
			return nil, err
		}
		ek, err := aesWrap(kek, cek)
		if err != nil {
			return nil, err
		}
		kemri, err := asn1.Marshal(kemRecipient{RID: r.rid, KEM: algID{Algorithm: kemOID}, KEMCT: ct, KDF: algID{Algorithm: oidHKDFSHA256}, KEKLength: 32, Wrap: wrap, EncryptedKey: ek})
		if err != nil {
			return nil, err
		}
		ori, err := asn1.MarshalWithParams(otherRecipient{Type: oidORIKEM, Value: asn1.RawValue{FullBytes: kemri}}, "tag:4")
		if err != nil {
			return nil, err
		}
		ris = append(ris, asn1.RawValue{FullBytes: ori})
	}
	// RFC 5083 §2.1: authAttrs MUST be present when the content type is not
	// id-data, and then MUST hold a content-type attribute equal to it. They
	// are authenticated as the GCM AAD, DER-encoded with the SET OF tag, so
	// the content type cannot be changed (signedData to data) unnoticed
	// (QA CRYPTO-6). Off by default: OpenSSL cannot read them.
	var authAttrs asn1.RawValue
	var aad []byte
	if o.AuthAttrs && !contentType.Equal(oidData) {
		attrs, err := contentTypeAttrs(contentType)
		if err != nil {
			return nil, err
		}
		authAttrs = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: attrs}
		aad, _ = asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: attrs})
	}
	b, _ := aes.NewCipher(cek)
	g, _ := cipher.NewGCM(b)
	sealed := g.Seal(nil, nonce, content, aad)
	params, err := asn1.Marshal(gcmParams{Nonce: nonce, ICVLen: 16})
	if err != nil {
		return nil, err
	}
	aed := authEnvelopedData{
		RecipientInfos: ris,
		Content: encryptedContentInfo{ContentType: contentType, Algorithm: algID{Algorithm: oidAES256GCM, Parameters: asn1.RawValue{FullBytes: params}},
			Encrypted: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: sealed[:len(sealed)-16]}},
		AuthAttrs: authAttrs,
		MAC:       sealed[len(sealed)-16:],
	}
	inner, err := asn1.Marshal(aed)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(contentInfo{ContentType: oidAuthEnvelopedDat, Content: asn1.RawValue{FullBytes: wrapExplicit0(inner)}})
}

// oidContentTypeAttr is the CMS content-type attribute (RFC 5652 §11.1).
var oidContentTypeAttr = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}

type attribute struct {
	Type   asn1.ObjectIdentifier
	Values []asn1.RawValue `asn1:"set"`
}

// contentTypeAttrs returns the contents of a SET OF Attribute holding one
// content-type attribute.
func contentTypeAttrs(ct asn1.ObjectIdentifier) ([]byte, error) {
	v, err := asn1.Marshal(ct)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(attribute{Type: oidContentTypeAttr, Values: []asn1.RawValue{{FullBytes: v}}})
}

// checkContentTypeAttr checks that the authenticated attributes (the
// contents of the SET) carry exactly one content-type attribute, equal to
// the content type of EncryptedContentInfo (RFC 5083 §2.1), which is not
// itself covered by the tag.
func checkContentTypeAttr(set []byte, want asn1.ObjectIdentifier) error {
	found := false
	for rest := set; len(rest) > 0; {
		var a attribute
		var err error
		if rest, err = asn1.Unmarshal(rest, &a); err != nil {
			return fmt.Errorf("cms: authenticated attributes: %w", err)
		}
		if !a.Type.Equal(oidContentTypeAttr) {
			continue
		}
		var ct asn1.ObjectIdentifier
		if found || len(a.Values) != 1 {
			return errors.New("cms: more than one content-type attribute")
		}
		if _, err := asn1.Unmarshal(a.Values[0].FullBytes, &ct); err != nil {
			return fmt.Errorf("cms: content-type attribute: %w", err)
		}
		if !ct.Equal(want) {
			return fmt.Errorf("cms: the content type %v does not match the authenticated content-type attribute %v", want, ct)
		}
		found = true
	}
	if !found {
		return errors.New("cms: authenticated attributes without a content-type attribute")
	}
	return nil
}

func wrapExplicit0(inner []byte) []byte {
	b, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: inner})
	return b
}

// Encode wraps DER the way the original message was stored.
func (m *Message) Encode(der []byte) []byte {
	switch m.Encoding {
	case PEM:
		return pem.EncodeToMemory(&pem.Block{Type: m.header, Bytes: der})
	case SMIME:
		hdr := smimeType(m.header)
		var body strings.Builder
		enc := base64.StdEncoding.EncodeToString(der)
		for len(enc) > 76 {
			body.WriteString(enc[:76] + m.eol)
			enc = enc[76:]
		}
		body.WriteString(enc + m.eol)
		return []byte(hdr + m.eol + m.eol + body.String())
	}
	return der
}

// smimeType sets smime-type=authEnveloped-data (RFC 8551) in the headers.
func smimeType(hdr string) string {
	lower := strings.ToLower(hdr)
	i := strings.Index(lower, "smime-type=")
	if i < 0 {
		return hdr
	}
	j := i + len("smime-type=")
	k := j
	for k < len(hdr) && hdr[k] != ';' && hdr[k] != '\r' && hdr[k] != '\n' && hdr[k] != ' ' {
		k++
	}
	return hdr[:j] + "authEnveloped-data" + hdr[k:]
}

// Upgrade decrypts data with keys and re-encrypts it to recipients,
// keeping the encoding. It returns the new message and the content.
func Upgrade(data []byte, keys []any, recipients []Recipient) (out, content []byte, err error) {
	return UpgradeWith(data, keys, recipients, Options{})
}

// UpgradeWith is Upgrade with options.
func UpgradeWith(data []byte, keys []any, recipients []Recipient, o Options) (out, content []byte, err error) {
	m, err := Parse(data)
	if err != nil {
		return nil, nil, err
	}
	content, ct, err := m.Decrypt(keys)
	if err != nil {
		return nil, nil, err
	}
	der, err := EncryptWith(content, ct, recipients, o)
	if err != nil {
		return nil, nil, err
	}
	return m.Encode(der), content, nil
}

// tripleDESUnwrap is the CMS Triple-DES key unwrap (RFC 3217), which
// OpenSSL uses with ECDH recipients when the content is 3DES.
func tripleDESUnwrap(kek, wrapped []byte) ([]byte, error) {
	if len(wrapped) != 40 {
		return nil, errors.New("cms: 3DES key unwrap: bad length")
	}
	b, err := des.NewTripleDESCipher(kek) // legacy CMS, read only to re-encrypt it
	if err != nil {
		return nil, err
	}
	temp3 := make([]byte, 40)
	cipher.NewCBCDecrypter(b, []byte{0x4a, 0xdd, 0xa2, 0x2c, 0x79, 0xe8, 0x21, 0x05}).CryptBlocks(temp3, wrapped)
	for i, j := 0, len(temp3)-1; i < j; i, j = i+1, j-1 {
		temp3[i], temp3[j] = temp3[j], temp3[i]
	}
	iv, temp1 := temp3[:8], temp3[8:]
	cekicv := make([]byte, 32)
	cipher.NewCBCDecrypter(b, iv).CryptBlocks(cekicv, temp1)
	cek, icv := cekicv[:24], cekicv[24:]
	sum := sha1.Sum(cek)
	if subtle.ConstantTimeCompare(sum[:8], icv) != 1 {
		return nil, errors.New("cms: 3DES key unwrap: integrity check failed")
	}
	return cek, nil
}

// ---------------------------------------------------------------- AES key wrap (RFC 3394)

var wrapIV = []byte{0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6}

func aesWrap(kek, key []byte) ([]byte, error) {
	if len(key)%8 != 0 || len(key) < 16 {
		return nil, errors.New("cms: key wrap: bad key length")
	}
	b, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	n := len(key) / 8
	a := append([]byte{}, wrapIV...)
	r := append([]byte{}, key...)
	buf := make([]byte, 16)
	for j := 0; j < 6; j++ {
		for i := 0; i < n; i++ {
			copy(buf, a)
			copy(buf[8:], r[i*8:i*8+8])
			b.Encrypt(buf, buf)
			t := uint64(n*j + i + 1)
			binary.BigEndian.PutUint64(a, binary.BigEndian.Uint64(buf[:8])^t)
			copy(r[i*8:], buf[8:])
		}
	}
	return append(a, r...), nil
}

func aesUnwrap(kek, wrapped []byte) ([]byte, error) {
	if len(wrapped)%8 != 0 || len(wrapped) < 24 {
		return nil, errors.New("cms: key unwrap: bad length")
	}
	b, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	n := len(wrapped)/8 - 1
	a := append([]byte{}, wrapped[:8]...)
	r := append([]byte{}, wrapped[8:]...)
	buf := make([]byte, 16)
	for j := 5; j >= 0; j-- {
		for i := n - 1; i >= 0; i-- {
			t := uint64(n*j + i + 1)
			binary.BigEndian.PutUint64(buf, binary.BigEndian.Uint64(a)^t)
			copy(buf[8:], r[i*8:i*8+8])
			b.Decrypt(buf, buf)
			copy(a, buf[:8])
			copy(r[i*8:], buf[8:])
		}
	}
	if subtle.ConstantTimeCompare(a, wrapIV) != 1 {
		return nil, errors.New("cms: key unwrap: integrity check failed")
	}
	return r, nil
}
