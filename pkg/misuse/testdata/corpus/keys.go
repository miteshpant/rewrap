package corpus

import (
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"os"

	"golang.org/x/crypto/chacha20poly1305"
)

var apiKey = []byte("super-secret-signing-key-0123456")

const keyHex = "000102030405060708090a0b0c0d0e0f000102030405060708090a0b0c0d0e0f"

// Positive: literal AES key.
func litKey() {
	aes.NewCipher([]byte("0123456789abcdef")) // want "go-hardcoded-key"
}

// Positive: package-level key for HMAC.
func sign(msg []byte) []byte {
	m := hmac.New(sha256.New, apiKey) // want "go-hardcoded-key"
	m.Write(msg)
	return m.Sum(nil)
}

// Positive: key decoded from a constant.
func hexKey() {
	key, _ := hex.DecodeString(keyHex)
	chacha20poly1305.New(key) // want "go-hardcoded-key"
}

// Positive: all-zero key.
func zeroKey() {
	var key [32]byte
	aes.NewCipher(key[:]) // want "go-hardcoded-key"
}

// Negative: key from the environment.
func envKey() {
	key, _ := hex.DecodeString(os.Getenv("APP_KEY"))
	aes.NewCipher(key)
}

// Negative: key as a parameter.
func paramKey(key []byte) {
	hmac.New(sha256.New, key)
}

// Negative: key derived at runtime.
func derived(master []byte) {
	sum := sha256.Sum256(master)
	aes.NewCipher(sum[:])
}
