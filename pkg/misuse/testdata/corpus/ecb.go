package corpus

import (
	"crypto/aes"
	"crypto/des"
)

// Positive: ECB by hand with AES.
func ecbEncrypt(key, src []byte) []byte {
	block, _ := aes.NewCipher(key)
	out := make([]byte, len(src))
	for i := 0; i < len(src); i += aes.BlockSize {
		block.Encrypt(out[i:i+aes.BlockSize], src[i:i+aes.BlockSize]) // want "go-ecb-mode"
	}
	return out
}

// Positive: ECB with 3DES.
func ecbDES(key, src []byte) []byte {
	block, _ := des.NewTripleDESCipher(key)
	out := make([]byte, len(src))
	for bs := 0; bs < len(src); bs += 8 {
		block.Decrypt(out[bs:bs+8], src[bs:bs+8]) // want "go-ecb-mode"
	}
	return out
}

// Negative: a single block operation (for example inside a MAC or key check value).
func kcv(key []byte) []byte {
	block, _ := aes.NewCipher(key)
	out := make([]byte, aes.BlockSize)
	block.Encrypt(out, make([]byte, aes.BlockSize))
	return out[:3]
}

// Negative: a loop calling an unrelated Encrypt method.
type codec struct{}

func (codec) Encrypt(dst, src []byte) {}

func many(c codec, items [][]byte) {
	for _, it := range items {
		c.Encrypt(it, it)
	}
}

// Negative: AES key wrap (RFC 3394) reuses one block buffer.
func keyWrapStep(key []byte, n int) {
	c, _ := aes.NewCipher(key)
	var block [16]byte
	for j := 0; j < n; j++ {
		c.Encrypt(block[:], block[:])
	}
}

// Negative: CTR_DRBG encrypts a counter into successive output blocks.
func drbg(key, v []byte) []byte {
	b, _ := aes.NewCipher(key)
	var buf [48]byte
	for i := 0; i < 3; i++ {
		b.Encrypt(buf[i*16:(i+1)*16], v)
	}
	return buf[:]
}
