// Package pgp provides the OpenPGP pieces of Rewrap's standards-first
// migration: post-quantum keys (v6, ML-DSA-65 + Ed25519 primary key with an
// ML-KEM-768 + X25519 encryption subkey), keyring loading, and encryption
// that refuses classical recipients.
//
// Primitives come from github.com/ProtonMail/go-crypto, which implements
// RFC 9580 and the IETF post-quantum OpenPGP draft.
package pgp

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// Key is a generated key pair in armored form.
type Key struct {
	Fingerprint    string
	PrivateArmored []byte
	PublicArmored  []byte
}

// config is used to generate keys and to encrypt. AEADConfig makes new keys
// advertise SEIPDv2 (RFC 9580 AEAD encryption, OCB), as v6 keys should, and
// makes messages to keys that advertise it use a v6 PKESK and SEIPDv2. Keys
// made by earlier versions do not advertise it, so messages to them keep
// using SEIPDv1, which their readers expect (QA CRYPTO-7).
func config() *packet.Config {
	return &packet.Config{
		Algorithm:     packet.PubKeyAlgoMldsa65Ed25519,
		V6Keys:        true,
		DefaultCipher: packet.CipherAES256,
		AEADConfig:    &packet.AEADConfig{DefaultMode: packet.AEADModeOCB},
	}
}

func armorEncode(w io.Writer, blockType string) (io.WriteCloser, error) {
	return armor.Encode(w, blockType, nil)
}

// GenerateKey creates a post-quantum OpenPGP key: a v6 ML-DSA-65 + Ed25519
// primary key with an ML-KEM-768 + X25519 encryption subkey.
func GenerateKey(name, email string) (*Key, error) {
	e, err := openpgp.NewEntity(name, "", email, config())
	if err != nil {
		return nil, fmt.Errorf("pgp: generate key: %w", err)
	}
	var priv, pub bytes.Buffer
	w, err := armorEncode(&priv, openpgp.PrivateKeyType)
	if err != nil {
		return nil, err
	}
	if err := e.SerializePrivate(w, nil); err != nil {
		return nil, err
	}
	w.Close()
	w, err = armorEncode(&pub, openpgp.PublicKeyType)
	if err != nil {
		return nil, err
	}
	if err := e.Serialize(w); err != nil {
		return nil, err
	}
	w.Close()
	return &Key{Fingerprint: strings.ToUpper(hex.EncodeToString(e.PrimaryKey.Fingerprint)), PrivateArmored: priv.Bytes(), PublicArmored: pub.Bytes()}, nil
}

// ReadKeyRing reads armored or binary keys and unlocks protected private keys
// with passphrase (if given).
func ReadKeyRing(r io.Reader, passphrase string) (openpgp.EntityList, error) {
	br := bufio.NewReader(r)
	var el openpgp.EntityList
	var err error
	if peek, _ := br.Peek(64); bytes.Contains(peek, []byte("-----BEGIN")) {
		el, err = openpgp.ReadArmoredKeyRing(br)
	} else {
		el, err = openpgp.ReadKeyRing(br)
	}
	if err != nil {
		return nil, fmt.Errorf("pgp: read keys: %w", err)
	}
	if passphrase != "" {
		for _, e := range el {
			if e.PrivateKey != nil && e.PrivateKey.Encrypted {
				if err := e.PrivateKey.Decrypt([]byte(passphrase)); err != nil {
					return nil, fmt.Errorf("pgp: unlock key: %w", err)
				}
			}
			for _, sk := range e.Subkeys {
				if sk.PrivateKey != nil && sk.PrivateKey.Encrypted {
					if err := sk.PrivateKey.Decrypt([]byte(passphrase)); err != nil {
						return nil, fmt.Errorf("pgp: unlock subkey: %w", err)
					}
				}
			}
		}
	}
	return el, nil
}

// ReadKeyRingFile reads keys from a file.
func ReadKeyRingFile(path, passphrase string) (openpgp.EntityList, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	el, err := ReadKeyRing(f, passphrase)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return el, nil
}

func isPQAlgo(a packet.PublicKeyAlgorithm) bool {
	return a == packet.PubKeyAlgoMlkem768X25519 || a == packet.PubKeyAlgoMlkem1024X448
}

// IsPostQuantumKey reports whether messages encrypted to e use a
// post-quantum (ML-KEM hybrid) encryption key.
func IsPostQuantumKey(e *openpgp.Entity) bool {
	k, ok := e.EncryptionKey(time.Now())
	return ok && k.PublicKey != nil && isPQAlgo(k.PublicKey.PubKeyAlgo)
}

// MessageIsPostQuantum reports whether every recipient of an OpenPGP message
// (armored or binary) uses a post-quantum algorithm.
func MessageIsPostQuantum(data []byte) bool {
	var r io.Reader = bytes.NewReader(data)
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("-----BEGIN PGP")) {
		blk, err := armor.Decode(bytes.NewReader(data))
		if err != nil {
			return false
		}
		r = blk.Body
	}
	pr := packet.NewReader(r)
	seen := 0
	for i := 0; i < 64; i++ {
		p, err := pr.Next()
		if err != nil {
			break
		}
		switch p := p.(type) {
		case *packet.EncryptedKey:
			if !isPQAlgo(p.Algo) {
				return false
			}
			seen++
		case *packet.SymmetricKeyEncrypted:
			return false // passphrase-based: not a recipient-key message
		case *packet.SymmetricallyEncrypted, *packet.AEADEncrypted:
			return seen > 0
		}
	}
	return false
}

// EncryptOptions configures Encrypt.
type EncryptOptions struct {
	Armor    bool
	FileName string
	ModTime  time.Time
}

// Encrypt encrypts src to recipients, all of which must be post-quantum.
func Encrypt(dst io.Writer, src io.Reader, recipients openpgp.EntityList, o EncryptOptions) error {
	if len(recipients) == 0 {
		return errors.New("pgp: no recipients")
	}
	for _, e := range recipients {
		if !IsPostQuantumKey(e) {
			id := ""
			for name := range e.Identities {
				id = name
				break
			}
			return fmt.Errorf("pgp: recipient %q is not post-quantum (needs an ML-KEM encryption subkey; create one with `rewrap pgp keygen`)", id)
		}
	}
	out := dst
	var aw io.WriteCloser
	if o.Armor {
		var err error
		if aw, err = armorEncode(dst, "PGP MESSAGE"); err != nil {
			return err
		}
		out = aw
	}
	w, err := openpgp.Encrypt(out, recipients, nil, &openpgp.FileHints{IsBinary: true, FileName: o.FileName, ModTime: o.ModTime}, config())
	if err != nil {
		return fmt.Errorf("pgp: encrypt: %w", err)
	}
	if _, err := io.Copy(w, src); err != nil {
		w.Close()
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	if aw != nil {
		return aw.Close()
	}
	return nil
}

// Decrypt opens an armored or binary OpenPGP message. Read the body fully:
// integrity is checked at the end of the stream. It does not check that the
// input holds nothing else: a migration, which replaces the file, uses
// OpenMessage and Finish instead.
func Decrypt(r io.Reader, keys openpgp.EntityList) (*openpgp.MessageDetails, error) {
	m, err := OpenMessage(r, keys)
	if err != nil {
		return nil, err
	}
	return m.Details, nil
}

// ErrNotOneMessage reports input that holds more than one OpenPGP message,
// or text around the armor: rewriting it from the first message alone would
// silently drop the rest.
var ErrNotOneMessage = errors.New("pgp: the file holds more than one OpenPGP message, or text around it; rewriting it would drop the rest: not changed")

// Message is one OpenPGP message being read.
type Message struct {
	Details *openpgp.MessageDetails
	Armored bool // the input is ASCII-armored
	outer   *bufio.Reader
	inner   io.Reader // the packets: outer itself, or the armor's body
}

// OpenMessage starts reading an OpenPGP message that must be the whole
// input: armored (only whitespace may surround the armor) or binary. After
// reading Details.UnverifiedBody to the end, call Finish.
func OpenMessage(r io.Reader, keys openpgp.EntityList) (*Message, error) {
	br := bufio.NewReader(r)
	m := &Message{outer: br, inner: br}
	peek, _ := br.Peek(64)
	lead := bytes.TrimLeft(peek, " \t\r\n")
	switch {
	case bytes.HasPrefix(lead, []byte("-----BEGIN PGP")):
		blk, err := armor.Decode(br)
		if err != nil {
			return nil, err
		}
		if blk.Type != "PGP MESSAGE" {
			return nil, fmt.Errorf("pgp: armored %s, not an encrypted message", blk.Type)
		}
		m.Armored, m.inner = true, blk.Body
	case bytes.Contains(peek, []byte("-----BEGIN PGP")):
		return nil, ErrNotOneMessage // text before the armor
	}
	md, err := openpgp.ReadMessage(m.inner, keys, nil, nil)
	if err != nil {
		return nil, err
	}
	m.Details = md
	return m, nil
}

// Finish checks, once the body was read to the end, that nothing follows the
// message: no further packets, and after the armor only whitespace.
func (m *Message) Finish() error {
	var one [1]byte
	if n, _ := io.ReadFull(m.inner, one[:]); n > 0 {
		return ErrNotOneMessage
	}
	if m.Armored {
		// The armor reader stops before its END line: allow that line, then
		// only whitespace. Anything longer than a page is not whitespace
		// worth keeping a file for, so it is refused unread.
		rest, err := io.ReadAll(io.LimitReader(m.outer, 64<<10))
		if err != nil {
			return err
		}
		rest = bytes.TrimLeft(rest, " \t\r\n")
		rest = bytes.TrimPrefix(rest, []byte("-----END PGP MESSAGE-----"))
		if len(bytes.TrimSpace(rest)) > 0 || len(rest) >= 64<<10 {
			return ErrNotOneMessage
		}
	}
	return nil
}
