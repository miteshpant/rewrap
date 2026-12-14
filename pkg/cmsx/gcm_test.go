package cmsx

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/asn1"
	"strings"
	"testing"
)

// QA CRYPTO-2: AES-GCM parameters may carry any nonce length and a tag of
// 12 to 16 bytes. Go cannot build a GCM with both a non-standard nonce and a
// short tag; such a message used to panic the process. It must be refused
// with an error, and every combination Go can open must still open.
func TestGCMNonceAndTagCombinations(t *testing.T) {
	cek := make([]byte, 32)
	plain := []byte("hello")
	for _, tc := range []struct {
		nonce, tag int
		ok         bool
	}{
		{12, 16, true},
		{12, 12, true},
		{16, 16, true},
		{8, 16, true},
		{16, 12, false},
		{8, 14, false},
	} {
		nonce := make([]byte, tc.nonce)
		b, _ := aes.NewCipher(cek)
		var g cipher.AEAD
		var err error
		if tc.nonce == 12 {
			g, err = cipher.NewGCMWithTagSize(b, tc.tag)
		} else {
			g, err = cipher.NewGCMWithNonceSize(b, tc.nonce)
		}
		if err != nil {
			t.Fatal(err)
		}
		sealed := g.Seal(nil, make([]byte, g.NonceSize()), plain, nil)
		mac := sealed[len(sealed)-g.Overhead():]
		if !tc.ok { // Go cannot seal this one; any tag of the declared size will do
			mac = make([]byte, tc.tag)
		}
		params, err := asn1.Marshal(gcmParams{Nonce: nonce, ICVLen: tc.tag})
		if err != nil {
			t.Fatal(err)
		}
		m := &Message{auth: true}
		m.aenv.MAC = mac
		eci := encryptedContentInfo{
			ContentType: oidData,
			Algorithm:   algID{Algorithm: oidAES256GCM, Parameters: asn1.RawValue{FullBytes: params}},
			Encrypted:   asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: sealed[:len(plain)]},
		}
		var got []byte
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("nonce %d, tag %d: panic: %v", tc.nonce, tc.tag, r)
				}
			}()
			got, err = m.decryptContent(eci, cek)
		}()
		switch {
		case tc.ok && (err != nil || string(got) != string(plain)):
			t.Errorf("nonce %d, tag %d: got %q, %v", tc.nonce, tc.tag, got, err)
		case !tc.ok && (err == nil || !strings.Contains(err.Error(), "not supported")):
			t.Errorf("nonce %d, tag %d: want a not-supported error, got %v", tc.nonce, tc.tag, err)
		}
	}
}
