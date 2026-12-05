package corpus

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
)

var fixedNonce = make([]byte, 12)

// Positive: package-level zero nonce reused for every message.
func sealGlobal(gcm cipher.AEAD, msg []byte) []byte {
	return gcm.Seal(nil, fixedNonce, msg, nil) // want "go-static-nonce"
}

// Positive: zero nonce created per call but never filled.
func sealZero(key, msg []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, gcm.NonceSize())
	return gcm.Seal(nonce, nonce, msg, nil), nil // want "go-static-nonce"
}

// Positive: literal nonce.
func sealLiteral(gcm cipher.AEAD, msg []byte) []byte {
	return gcm.Seal(nil, []byte("123456789012"), msg, nil) // want "go-static-nonce"
}

// Positive: array nonce never written.
func sealArray(gcm cipher.AEAD, msg []byte) []byte {
	var nonce [12]byte
	return gcm.Seal(nil, nonce[:], msg, nil) // want "go-static-nonce"
}

// Positive: inline make.
func sealInline(aead cipher.AEAD, msg []byte) []byte {
	return aead.Seal(nil, make([]byte, aead.NonceSize()), msg, nil) // want "go-static-nonce"
}

// Positive: byte literal nonce with XChaCha.
func sealXChaCha(key, msg []byte) []byte {
	aead, _ := chacha20poly1305.NewX(key)
	nonce := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23}
	return aead.Seal(nil, nonce, msg, nil) // want "go-static-nonce"
}

// Negative: random nonce.
func sealRandom(gcm cipher.AEAD, msg []byte) ([]byte, error) {
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, msg, nil), nil
}

// Negative: io.ReadFull from crypto/rand.
func sealReadFull(gcm cipher.AEAD, msg []byte) ([]byte, error) {
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, msg, nil), nil
}

// Negative: counter nonce (unique per message, as in TLS records).
func sealCounter(gcm cipher.AEAD, seq uint64, msg []byte) []byte {
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], seq)
	return gcm.Seal(nil, nonce[:], msg, nil)
}

// Negative: nonce provided by the caller.
func sealWith(gcm cipher.AEAD, nonce, msg []byte) []byte {
	return gcm.Seal(nil, nonce, msg, nil)
}

// Negative: decryption reads the nonce from the message.
func open(gcm cipher.AEAD, data []byte) ([]byte, error) {
	ns := gcm.NonceSize()
	nonce, ct := data[:ns], data[ns:]
	return gcm.Open(nil, nonce, ct, nil)
}

// Negative: nonce filled byte by byte from a counter.
func sealIndexed(gcm cipher.AEAD, ctr byte, msg []byte) []byte {
	nonce := make([]byte, 12)
	nonce[11] = ctr
	return gcm.Seal(nil, nonce, msg, nil)
}

// Negative: nonce copied from a random source.
func sealCopy(gcm cipher.AEAD, src, msg []byte) []byte {
	nonce := make([]byte, 12)
	copy(nonce, src)
	return gcm.Seal(nil, nonce, msg, nil)
}

// Negative: an all-zero nonce is acceptable with a single-use key, but we
// cannot know the key is single-use; this case uses a fresh random key.
func sealFreshKey(msg []byte) ([]byte, []byte) {
	key := make([]byte, 32)
	rand.Read(key)
	aead, _ := chacha20poly1305.New(key)
	nonce := make([]byte, aead.NonceSize())
	rand.Read(nonce)
	return key, aead.Seal(nil, nonce, msg, nil)
}
