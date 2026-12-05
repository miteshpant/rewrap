package corpus

import (
	stdpbkdf2 "crypto/pbkdf2"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/pbkdf2"
	"golang.org/x/crypto/scrypt"
)

const iterations = 1000

// Positive: too few PBKDF2 iterations (x/crypto argument order).
func weakPBKDF2(password, salt []byte) []byte {
	return pbkdf2.Key(password, salt, 4096, 32, sha256.New) // want "go-weak-kdf"
}

// Positive: constant iteration count, SHA-1.
func weakConst(password, salt []byte) []byte {
	return pbkdf2.Key(password, salt, iterations, 32, sha1.New) // want "go-weak-kdf"
}

// Positive: standard library crypto/pbkdf2 argument order.
func weakStd(password string, salt []byte) ([]byte, error) {
	return stdpbkdf2.Key(sha256.New, password, salt, 10000, 32) // want "go-weak-kdf"
}

// Positive: fixed salt.
func fixedSalt(password []byte) []byte {
	return pbkdf2.Key(password, []byte("static-salt"), 600000, 32, sha256.New) // want "go-static-salt"
}

// Positive: weak scrypt cost.
func weakScrypt(password, salt []byte) ([]byte, error) {
	return scrypt.Key(password, salt, 1024, 8, 1, 32) // want "go-weak-kdf"
}

// Positive: argon2 with little memory.
func weakArgon(password, salt []byte) []byte {
	return argon2.IDKey(password, salt, 1, 4*1024, 4, 32) // want "go-weak-kdf"
}

// Positive: a fast hash used as a password KDF.
func hashPassword(password string) []byte {
	sum := sha256.Sum256([]byte(password)) // want "go-weak-kdf"
	return sum[:]
}

// Negative: strong PBKDF2 settings.
func goodPBKDF2(password, salt []byte) []byte {
	return pbkdf2.Key(password, salt, 600000, 32, sha256.New)
}

// Negative: SHA-512 at the recommended count.
func goodSHA512(password, salt []byte) []byte {
	return pbkdf2.Key(password, salt, 210000, 64, sha512.New)
}

// Negative: strong scrypt and argon2.
func goodScrypt(password, salt []byte) ([]byte, error) {
	return scrypt.Key(password, salt, 1<<17, 8, 1, 32)
}

func goodArgon(password, salt []byte) []byte {
	return argon2.IDKey(password, salt, 2, 64*1024, 4, 32)
}

// Negative: hashing data that is not a password.
func checksum(data []byte) [32]byte {
	return sha256.Sum256(data)
}
