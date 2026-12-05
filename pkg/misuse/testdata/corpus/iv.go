package corpus

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
)

var staticIV = []byte("0123456789abcdef")

// Positive: CBC with a static IV.
func cbcStatic(block cipher.Block, dst, src []byte) {
	mode := cipher.NewCBCEncrypter(block, staticIV) // want "go-static-iv"
	mode.CryptBlocks(dst, src)
}

// Positive: CTR with a zero IV.
func ctrZero(key, dst, src []byte) {
	block, _ := aes.NewCipher(key)
	iv := make([]byte, aes.BlockSize)
	cipher.NewCTR(block, iv).XORKeyStream(dst, src) // want "go-static-iv"
}

// Positive: CFB with a literal IV.
func cfbLiteral(block cipher.Block, dst, src []byte) {
	cipher.NewCFBEncrypter(block, []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}).XORKeyStream(dst, src) // want "go-static-iv"
}

// Negative: random IV prepended to the ciphertext.
func cbcRandom(block cipher.Block, src []byte) []byte {
	out := make([]byte, aes.BlockSize+len(src))
	iv := out[:aes.BlockSize]
	if _, err := rand.Read(iv); err != nil {
		panic(err)
	}
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out[aes.BlockSize:], src)
	return out
}

// Negative: decryption takes the IV from the ciphertext.
func cbcDecrypt(block cipher.Block, data []byte) []byte {
	iv, ct := data[:aes.BlockSize], data[aes.BlockSize:]
	out := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, ct)
	return out
}

// Negative: IV from a parameter.
func ctrWith(block cipher.Block, iv, dst, src []byte) {
	cipher.NewCTR(block, iv).XORKeyStream(dst, src)
}
