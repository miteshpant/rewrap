package scan

import (
	"testing"
)

// FuzzDetect: detectors run on arbitrary files and must never panic or hang.
func FuzzDetect(f *testing.F) {
	seeds := [][]byte{
		[]byte("age-encryption.org/v1\n-> X25519 a\nb\n--- c\n"),
		[]byte("-----BEGIN PGP MESSAGE-----\n\nwcBMA\n-----END PGP MESSAGE-----\n"),
		[]byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"),
		[]byte("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEA\n-----END OPENSSH PRIVATE KEY-----\n"),
		[]byte("Salted__12345678"),
		[]byte("PK\x03\x04\x14\x00\x01\x00\x08\x00"),
		[]byte("RWP\x01\x00\x00\x00\x02{}"),
		[]byte("eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0.a.b.c.d"),
		{0x30, 0x82, 0x01, 0x00, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x03},
		{0x85, 0x01, 0x0c, 0x03},
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, name := range []string{"x", "x.p12"} {
			if fd := Detect(name, data, Options{SecrecyYears: 5}); fd != nil && fd.Format == "" {
				t.Fatal("finding without format")
			}
		}
	})
}

// FuzzDeep: archives and text files from disk are untrusted; deep
// scanning must never panic or hang.
func FuzzDeep(f *testing.F) {
	f.Add([]byte("PK\x03\x04garbage"), "a.zip")
	f.Add([]byte{0x1f, 0x8b, 0x08, 0x00}, "a.tgz")
	f.Add([]byte("data: LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVktLS0tLQ=="), "s.yaml")
	f.Add([]byte(`{"private_key":"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"}`), "k.json")
	f.Fuzz(func(t *testing.T, data []byte, name string) {
		deepFindings(name, data, nil, Options{}, 0)
	})
}
