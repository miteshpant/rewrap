// Package zipx re-encrypts password-protected ZIP archives with WinZip
// AES-256 (AE-2), the format 7-Zip, WinZip and most unzip tools read.
//
// Traditional PKWARE encryption ("ZipCrypto") is broken by known-plaintext
// attacks today, regardless of quantum computers; AES-128 and AES-192
// entries are raised to AES-256. Compressed data, names, times, comments
// and unencrypted entries are kept; only the encryption changes. Every
// entry's content is checked (CRC or HMAC) while reading, and the output
// is verified by decrypting it again before it is used.
package zipx

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"crypto/aes"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"
)

// Kinds of entry encryption.
const (
	KindPlain     = "none"
	KindZipCrypto = "ZipCrypto"
	KindAES128    = "AES-128"
	KindAES192    = "AES-192"
	KindAES256    = "AES-256"
)

// MaxEntry bounds an entry held in memory while re-encrypting.
const MaxEntry = 4 << 30

// ErrPassword means the password does not open an entry.
var ErrPassword = errors.New("zip: wrong password")

// ErrMethod means an entry uses a compression method Rewrap cannot verify.
var ErrMethod = errors.New("zip: compression method not supported")

// Result counts entries by what happened to them.
type Result struct {
	Upgraded int               // re-encrypted with AES-256
	Kept     int               // already AES-256 with the same password: copied as they were
	Plain    int               // not encrypted: copied as they were
	Before   map[string]string // encryption of each encrypted entry before
	Contents map[string][32]byte
}

// aesExtra is the WinZip AES extra field (0x9901).
type aesExtra struct {
	version  uint16 // 1 = AE-1 (CRC kept), 2 = AE-2
	strength byte   // 1, 2, 3 = AES-128, -192, -256
	method   uint16 // the real compression method
}

func parseAESExtra(extra []byte) (aesExtra, bool) {
	for len(extra) >= 4 {
		id, n := binary.LittleEndian.Uint16(extra), int(binary.LittleEndian.Uint16(extra[2:]))
		if 4+n > len(extra) {
			return aesExtra{}, false
		}
		if id == 0x9901 && n >= 7 {
			d := extra[4:]
			return aesExtra{version: binary.LittleEndian.Uint16(d), strength: d[4], method: binary.LittleEndian.Uint16(d[5:])}, true
		}
		extra = extra[4+n:]
	}
	return aesExtra{}, false
}

// withoutExtra drops extra fields with the given IDs.
func withoutExtra(extra []byte, ids ...uint16) []byte {
	var out []byte
	for len(extra) >= 4 {
		id, n := binary.LittleEndian.Uint16(extra), int(binary.LittleEndian.Uint16(extra[2:]))
		if 4+n > len(extra) {
			break
		}
		drop := false
		for _, x := range ids {
			drop = drop || id == x
		}
		if !drop {
			out = append(out, extra[:4+n]...)
		}
		extra = extra[4+n:]
	}
	return out
}

// Kind reports how an entry is encrypted.
func Kind(f *zip.File) string {
	if f.Flags&1 == 0 {
		return KindPlain
	}
	if f.Method == 99 {
		if a, ok := parseAESExtra(f.Extra); ok {
			switch a.strength {
			case 1:
				return KindAES128
			case 2:
				return KindAES192
			case 3:
				return KindAES256
			}
		}
		return "AES (unknown strength)"
	}
	if f.Flags&0x40 != 0 {
		return "PKWARE strong encryption"
	}
	return KindZipCrypto
}

// NeedsUpgrade reports whether any encrypted entry is not AES-256.
func NeedsUpgrade(r *zip.Reader) bool {
	for _, f := range r.File {
		if k := Kind(f); k != KindPlain && k != KindAES256 {
			return true
		}
	}
	return false
}

// Encrypted reports whether any entry is encrypted.
func Encrypted(r *zip.Reader) bool {
	for _, f := range r.File {
		if f.Flags&1 != 0 {
			return true
		}
	}
	return false
}

// decryptEntry returns an encrypted entry's compressed bytes and its real
// compression method, after checking the password and integrity.
func decryptEntry(f *zip.File, password []byte) ([]byte, uint16, error) {
	if f.CompressedSize64 > MaxEntry {
		return nil, 0, fmt.Errorf("zip: %s is larger than %d bytes", f.Name, int64(MaxEntry))
	}
	rr, err := f.OpenRaw()
	if err != nil {
		return nil, 0, err
	}
	raw, err := io.ReadAll(rr)
	if err != nil {
		return nil, 0, err
	}
	switch Kind(f) {
	case KindZipCrypto:
		if len(raw) < 12 {
			return nil, 0, fmt.Errorf("zip: %s: truncated", f.Name)
		}
		z := newZipCrypto(password)
		hdr := z.decrypt(append([]byte{}, raw[:12]...))
		check := byte(f.CRC32 >> 24)
		if f.Flags&0x8 != 0 {
			check = byte(f.ModifiedTime >> 8)
		}
		if hdr[11] != check {
			return nil, 0, fmt.Errorf("%w for %s", ErrPassword, f.Name)
		}
		return z.decrypt(raw[12:]), f.Method, nil
	case KindAES128, KindAES192, KindAES256:
		a, _ := parseAESExtra(f.Extra)
		data, err := aeOpen(raw, password, int(a.strength))
		if err != nil {
			return nil, 0, fmt.Errorf("%s: %w", f.Name, err)
		}
		return data, a.method, nil
	}
	return nil, 0, fmt.Errorf("zip: %s: %s is not supported", f.Name, Kind(f))
}

// contentHash decompresses an entry as a stream and returns the SHA-256 of
// its content, checking its size and, when asked, its CRC-32. Nothing is
// held in memory but the compressed bytes: a small entry that declares and
// inflates to gigabytes costs time, not memory (QA MIG-8), and inflating
// past the declared size stops at once.
func contentHash(name string, data []byte, method uint16, size uint64, crc uint32, checkCRC bool) ([32]byte, error) {
	var r io.Reader
	switch method {
	case zip.Store:
		r = bytes.NewReader(data)
	case zip.Deflate:
		fr := flate.NewReader(bytes.NewReader(data))
		defer fr.Close()
		r = fr
	default:
		return [32]byte{}, fmt.Errorf("%w: %s uses compression method %d (only stored and deflated entries can be verified); not changed", ErrMethod, name, method)
	}
	h, c := sha256.New(), crc32.NewIEEE()
	n, err := io.Copy(io.MultiWriter(h, c), io.LimitReader(r, int64(min(size, math.MaxInt64-1))+1))
	if err != nil {
		return [32]byte{}, fmt.Errorf("zip: %s: %w", name, err)
	}
	if uint64(n) != size {
		return [32]byte{}, fmt.Errorf("zip: %s: size differs (corrupt or wrong password)", name)
	}
	if checkCRC && c.Sum32() != crc {
		return [32]byte{}, fmt.Errorf("zip: %s: CRC differs (corrupt or wrong password)", name)
	}
	var sum [32]byte
	h.Sum(sum[:0])
	return sum, nil
}

// Upgrade writes a copy of the archive with every encrypted entry in
// WinZip AES-256 (AE-2) under newPassword (oldPassword when empty).
func Upgrade(dst io.Writer, src io.ReaderAt, size int64, oldPassword, newPassword []byte) (*Result, error) {
	zr, err := zip.NewReader(src, size)
	if err != nil {
		return nil, err
	}
	if err := CheckLayout(src, size, zr); err != nil {
		return nil, err
	}
	if len(newPassword) == 0 {
		newPassword = oldPassword
	}
	samePassword := bytes.Equal(oldPassword, newPassword)
	res := &Result{Before: map[string]string{}, Contents: map[string][32]byte{}}
	zw := zip.NewWriter(dst)
	for _, f := range zr.File {
		kind := Kind(f)
		if kind == KindPlain || kind == KindAES256 && samePassword {
			if kind == KindAES256 {
				// Check it opens with the password, so the archive stays usable as a whole.
				data, method, err := decryptEntry(f, oldPassword)
				if err != nil {
					return nil, err
				}
				sum, err := contentHash(f.Name, data, method, f.UncompressedSize64, f.CRC32, f.CRC32 != 0)
				if err != nil {
					return nil, err
				}
				res.Contents[f.Name] = sum
				res.Before[f.Name] = kind
				res.Kept++
			} else {
				res.Plain++
			}
			if err := copyRaw(zw, f); err != nil {
				return nil, err
			}
			continue
		}
		data, method, err := decryptEntry(f, oldPassword)
		if err != nil {
			return nil, err
		}
		sum, err := contentHash(f.Name, data, method, f.UncompressedSize64, f.CRC32, kind == KindZipCrypto || f.CRC32 != 0)
		if err != nil {
			if kind == KindZipCrypto && !errors.Is(err, ErrMethod) {
				// ZipCrypto checks the password with one byte: a wrong one
				// passes 1 time in 256 and shows up here instead.
				return nil, fmt.Errorf("%w, or the entry is corrupt (%v)", ErrPassword, err)
			}
			return nil, err
		}
		res.Contents[f.Name] = sum
		res.Before[f.Name] = kind
		sealed, err := aeSeal(data, newPassword)
		if err != nil {
			return nil, err
		}
		fh := f.FileHeader
		fh.Method = 99
		fh.Flags = (fh.Flags | 1) &^ 0x8
		fh.CRC32 = 0 // AE-2: the CRC would reveal something about the content
		fh.CompressedSize64 = uint64(len(sealed))
		fh.Extra = append(withoutExtra(fh.Extra, 0x9901, 0x0001), 0x01, 0x99, 7, 0, 2, 0, 'A', 'E', 3, byte(method), byte(method>>8))
		w, err := zw.CreateRaw(&fh)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(sealed); err != nil {
			return nil, err
		}
		res.Upgraded++
	}
	if err := zw.SetComment(zr.Comment); err != nil {
		return nil, err
	}
	return res, zw.Close()
}

// CheckPassword decrypts every encrypted entry with password and checks its
// integrity, as Upgrade does, without writing anything: a plan can then say
// that an archive will fail rather than that it will be upgraded.
func CheckPassword(zr *zip.Reader, password []byte) error {
	for _, f := range zr.File {
		kind := Kind(f)
		if kind == KindPlain {
			continue
		}
		data, method, err := decryptEntry(f, password)
		if err != nil {
			return err
		}
		if _, err := contentHash(f.Name, data, method, f.UncompressedSize64, f.CRC32, kind == KindZipCrypto || f.CRC32 != 0); err != nil {
			if kind == KindZipCrypto && !errors.Is(err, ErrMethod) {
				return fmt.Errorf("%w, or the entry is corrupt (%v)", ErrPassword, err)
			}
			return err
		}
	}
	return nil
}

func copyRaw(zw *zip.Writer, f *zip.File) error {
	fh := f.FileHeader
	fh.Extra = withoutExtra(fh.Extra, 0x0001)
	rr, err := f.OpenRaw()
	if err != nil {
		return err
	}
	w, err := zw.CreateRaw(&fh)
	if err != nil {
		return err
	}
	_, err = io.Copy(w, rr)
	return err
}

// Verify decrypts every entry of an upgraded archive with password and
// checks that each encrypted entry is AES-256 and has the content hash in
// want (from Upgrade), and that no entry is missing.
func Verify(src io.ReaderAt, size int64, password []byte, want map[string][32]byte) error {
	zr, err := zip.NewReader(src, size)
	if err != nil {
		return err
	}
	seen := 0
	for _, f := range zr.File {
		k := Kind(f)
		if k == KindPlain {
			continue
		}
		if k != KindAES256 {
			return fmt.Errorf("zip: %s is still %s", f.Name, k)
		}
		data, method, err := decryptEntry(f, password)
		if err != nil {
			return err
		}
		sum, err := contentHash(f.Name, data, method, f.UncompressedSize64, f.CRC32, f.CRC32 != 0)
		if err != nil {
			return err
		}
		if w, ok := want[f.Name]; !ok || sum != w {
			return fmt.Errorf("zip: %s: content differs after re-encryption", f.Name)
		}
		seen++
	}
	if seen != len(want) {
		return fmt.Errorf("zip: %d encrypted entries expected, %d found", len(want), seen)
	}
	return nil
}

// ---------------------------------------------------------------- ZipCrypto

type zipCrypto struct{ k0, k1, k2 uint32 }

func newZipCrypto(password []byte) *zipCrypto {
	z := &zipCrypto{0x12345678, 0x23456789, 0x34567890}
	for _, b := range password {
		z.update(b)
	}
	return z
}

func (z *zipCrypto) update(b byte) {
	z.k0 = crc32.IEEETable[byte(z.k0)^b] ^ (z.k0 >> 8)
	z.k1 = (z.k1+(z.k0&0xff))*134775813 + 1
	z.k2 = crc32.IEEETable[byte(z.k2)^byte(z.k1>>24)] ^ (z.k2 >> 8)
}

func (z *zipCrypto) decrypt(b []byte) []byte {
	for i, c := range b {
		t := z.k2 | 2
		p := c ^ byte((t*(t^1))>>8)
		z.update(p)
		b[i] = p
	}
	return b
}

// ---------------------------------------------------------------- WinZip AES

func aeKeys(password, salt []byte, keyLen int) (enc, mac, pwv []byte, err error) {
	dk, err := pbkdf2.Key(sha1.New, string(password), salt, 1000, 2*keyLen+2) //rewrap:ignore go-weak-kdf the WinZip AES format requires it
	if err != nil {
		return nil, nil, nil, err
	}
	return dk[:keyLen], dk[keyLen : 2*keyLen], dk[2*keyLen:], nil
}

// aeCTR is AES in counter mode with WinZip's little-endian counter,
// starting at 1.
func aeCTR(key, data []byte) []byte {
	b, _ := aes.NewCipher(key)
	out := make([]byte, len(data))
	var ctr, ks [16]byte
	for i, n := 0, uint64(1); i < len(data); i, n = i+16, n+1 {
		binary.LittleEndian.PutUint64(ctr[:8], n)
		b.Encrypt(ks[:], ctr[:])
		subtle.XORBytes(out[i:], data[i:], ks[:])
	}
	return out
}

func aeSeal(data, password []byte) ([]byte, error) {
	salt := make([]byte, 16)
	rand.Read(salt)
	enc, mac, pwv, err := aeKeys(password, salt, 32)
	if err != nil {
		return nil, err
	}
	ct := aeCTR(enc, data)
	h := hmac.New(sha1.New, mac)
	h.Write(ct)
	out := append(append(append(salt, pwv...), ct...), h.Sum(nil)[:10]...)
	return out, nil
}

func aeOpen(raw, password []byte, strength int) ([]byte, error) {
	keyLen := map[int]int{1: 16, 2: 24, 3: 32}[strength]
	if keyLen == 0 {
		return nil, errors.New("zip: unknown AES strength")
	}
	saltLen := keyLen / 2
	if len(raw) < saltLen+2+10 {
		return nil, errors.New("zip: truncated AES entry")
	}
	salt, pv := raw[:saltLen], raw[saltLen:saltLen+2]
	ct, tag := raw[saltLen+2:len(raw)-10], raw[len(raw)-10:]
	enc, mac, pwv, err := aeKeys(password, salt, keyLen)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(pv, pwv) != 1 {
		return nil, ErrPassword
	}
	h := hmac.New(sha1.New, mac)
	h.Write(ct)
	if !hmac.Equal(h.Sum(nil)[:10], tag) {
		return nil, errors.New("zip: authentication failed (corrupt)")
	}
	return aeCTR(enc, ct), nil
}
