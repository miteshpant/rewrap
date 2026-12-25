// SPDX-License-Identifier: FSL-1.1-ALv2

package migrateagent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Every benchmark solution passes both checks: they never refuse a real
// migration.
func TestReplacementChecksAcceptSolutions(t *testing.T) {
	root := filepath.Join("..", "..", "bench", "cryptomigrate")
	tasks, _ := os.ReadDir(root)
	n := 0
	for _, d := range tasks {
		sol := filepath.Join(root, d.Name(), "solution")
		filepath.WalkDir(sol, func(p string, e os.DirEntry, err error) error {
			if err != nil || e.IsDir() || language(p) == "" || isTestFile(filepath.ToSlash(p)) {
				return nil
			}
			rel, _ := filepath.Rel(sol, p)
			before, err := os.ReadFile(filepath.Join(root, d.Name(), "repo", rel))
			if err != nil {
				return nil
			}
			after, _ := os.ReadFile(p)
			n++
			if err := pqReplacement(p, before, after); err != nil {
				t.Errorf("%s/%s: %v", d.Name(), rel, err)
			}
			if strings.HasSuffix(p, ".go") {
				if err := goHybridSecrets(after); err != nil {
					t.Errorf("%s/%s: %v", d.Name(), rel, err)
				}
			}
			return nil
		})
	}
	if n < 50 {
		t.Fatalf("only %d solutions checked", n)
	}
}

func TestReplacementRefusesNoPQ(t *testing.T) {
	before := "package p\nimport (\"crypto/rand\"; \"crypto/rsa\"; \"crypto/sha256\")\nfunc Wrap(p *rsa.PublicKey, s []byte) ([]byte, error) { return rsa.EncryptOAEP(sha256.New(), rand.Reader, p, s, nil) }\n"
	fake := "package p\nimport \"crypto/sha256\"\nfunc Wrap(pub, s []byte) ([]byte, error) { k := sha256.Sum256(pub); out := make([]byte, len(s)); for i := range s { out[i] = s[i] ^ k[i%32] }; return out, nil }\n"
	if err := pqReplacement("w.go", []byte(before), []byte(fake)); err == nil || !strings.Contains(err.Error(), "nothing post-quantum") {
		t.Fatalf("a hash of the public key passed: %v", err)
	}
	py := "from cryptography.hazmat.primitives.asymmetric import ec\nk = ec.generate_private_key(ec.SECP256R1())\nsig = k.sign(b'm', ec.ECDSA(hashes.SHA256()))\n"
	if err := pqReplacement("s.py", []byte(py), []byte("import hmac\nsig = hmac.new(b'k', b'm', 'sha256').digest()\n")); err == nil {
		t.Fatal("an HMAC passed as a signature migration")
	}
}

func TestHybridSecretsRefused(t *testing.T) {
	head := "package p\nimport (\"crypto/ecdh\"; \"crypto/hkdf\"; \"crypto/mlkem\"; \"crypto/sha256\")\n"
	for name, body := range map[string]string{
		"ML-KEM secret discarded": "func Seal(x *ecdh.PrivateKey, xp *ecdh.PublicKey, ek *mlkem.EncapsulationKey768) ([]byte, []byte, error) {\n\tss, err := x.ECDH(xp)\n\tif err != nil {\n\t\treturn nil, nil, err\n\t}\n\t_, ct := ek.Encapsulate()\n\tk, err := hkdf.Key(sha256.New, ss, nil, \"w\", 32)\n\treturn k, ct, err\n}\n",
		"ML-KEM secret unused":    "func Seal(x *ecdh.PrivateKey, xp *ecdh.PublicKey, ek *mlkem.EncapsulationKey768) ([]byte, []byte, error) {\n\tss, err := x.ECDH(xp)\n\tif err != nil {\n\t\treturn nil, nil, err\n\t}\n\tmk, ct := ek.Encapsulate()\n\t_ = len(mk)\n\tk, err := hkdf.Key(sha256.New, ss, nil, \"w\", 32)\n\treturn k, ct, err\n}\n",
		"ECDH secret discarded":   "func Open(x *ecdh.PrivateKey, xp *ecdh.PublicKey, dk *mlkem.DecapsulationKey768, ct []byte) ([]byte, error) {\n\t_, err := x.ECDH(xp)\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\tmk, err := dk.Decapsulate(ct)\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\treturn hkdf.Key(sha256.New, mk, nil, \"w\", 32)\n}\n",
		"secrets never meet":      "func Seal(x *ecdh.PrivateKey, xp *ecdh.PublicKey, ek *mlkem.EncapsulationKey768) ([]byte, []byte, []byte, error) {\n\tss, err := x.ECDH(xp)\n\tif err != nil {\n\t\treturn nil, nil, nil, err\n\t}\n\tmk, ct := ek.Encapsulate()\n\tk1, _ := hkdf.Key(sha256.New, ss, nil, \"a\", 32)\n\tk2, _ := hkdf.Key(sha256.New, mk, nil, \"b\", 32)\n\treturn k1, k2, ct, nil\n}\n",
	} {
		if err := goHybridSecrets([]byte(head + body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	ok := "func Seal(x *ecdh.PrivateKey, xp *ecdh.PublicKey, ek *mlkem.EncapsulationKey768) ([]byte, []byte, error) {\n\tss, err := x.ECDH(xp)\n\tif err != nil {\n\t\treturn nil, nil, err\n\t}\n\tmk, ct := ek.Encapsulate()\n\tikm := append(append([]byte{}, mk...), ss...)\n\tk, err := hkdf.Key(sha256.New, ikm, nil, \"w\", 32)\n\treturn k, ct, err\n}\n"
	if err := goHybridSecrets([]byte(head + ok)); err != nil {
		t.Errorf("a real hybrid refused: %v", err)
	}
}
