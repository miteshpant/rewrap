// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
)

// Secrets entered in the browser (a tracker's API token, for example) are
// stored in the database encrypted with AES-256-GCM. The key is derived from
// the audit key, which lives outside the database, so a copy of the
// database alone does not reveal them. Each purpose gets its own key and is
// bound into the ciphertext, so a value sealed for one use cannot be opened
// as another.

const sealPrefix = "v1:"

func (s *Server) secretAEAD(purpose string) (cipher.AEAD, error) {
	if purpose == "" {
		return nil, errors.New("server: secret purpose is required")
	}
	k, err := hkdf.Key(sha256.New, s.auditKey, nil, "rewrap secret: "+purpose, 32)
	if err != nil {
		return nil, err
	}
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// SealSecret encrypts a secret for storage in the database.
func (s *Server) SealSecret(purpose string, plain []byte) (string, error) {
	a, err := s.secretAEAD(purpose)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, a.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return sealPrefix + base64.RawStdEncoding.EncodeToString(a.Seal(nonce, nonce, plain, []byte(purpose))), nil
}

// ErrSecretUnreadable means a stored secret cannot be decrypted, most often
// because the audit key was replaced. It has to be entered again.
var ErrSecretUnreadable = errors.New("a stored secret cannot be decrypted (was the audit key replaced?); enter it again")

// OpenSecret decrypts a value from SealSecret.
func (s *Server) OpenSecret(purpose, sealed string) ([]byte, error) {
	a, err := s.secretAEAD(purpose)
	if err != nil {
		return nil, err
	}
	raw, ok := strings.CutPrefix(sealed, sealPrefix)
	if !ok {
		return nil, ErrSecretUnreadable
	}
	b, err := base64.RawStdEncoding.DecodeString(raw)
	if err != nil || len(b) < a.NonceSize() {
		return nil, ErrSecretUnreadable
	}
	p, err := a.Open(nil, b[:a.NonceSize()], b[a.NonceSize():], []byte(purpose))
	if err != nil {
		return nil, ErrSecretUnreadable
	}
	return p, nil
}
