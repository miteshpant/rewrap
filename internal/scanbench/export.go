// SPDX-License-Identifier: FSL-1.1-ALv2

package scanbench

import "errors"

// ZipCrypto writes a one-entry ZIP encrypted with the traditional PKWARE
// cipher, as `zip -e` does (for the test corpus).
func ZipCrypto(name string, data []byte, password string) ([]byte, error) {
	g := &gen{}
	b := zipCrypto(g, name, data, password)
	return b, g.err
}

// ZipAES writes a one-entry WinZip AE-2 ZIP with a 128- or 256-bit key.
func ZipAES(name string, data []byte, password string, bits int) ([]byte, error) {
	if bits != 128 && bits != 256 {
		return nil, errors.New("ZipAES: 128 or 256 bits")
	}
	g := &gen{}
	b := zipAESBits(g, name, data, password, bits)
	return b, g.err
}
