package scan

import (
	"strings"
	"testing"

	"github.com/miteshpant/rewrap/pkg/algo"
)

func codeFinding(t *testing.T, name, src string) *Finding {
	t.Helper()
	f := Detect(name, []byte(src), Options{SecrecyYears: 5})
	if f == nil {
		t.Fatalf("%s: nothing detected", name)
	}
	if f.Format != FormatCode {
		t.Fatalf("%s: format %q", name, f.Format)
	}
	return f
}

func TestCodeGo(t *testing.T) {
	src := `package main

import "crypto/rsa"

func main() {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	h := md5.New()
	c, _ := des.NewTripleDESCipher(key)
}
`
	f := codeFinding(t, "main.go", src)
	for _, want := range []string{"RSA", "MD5", "3DES"} {
		if !hasAlgo(f, want) {
			t.Errorf("missing %s in %v", want, f.Algorithms)
		}
	}
	if f.Line != 6 || !strings.Contains(f.Detail, "line 7") {
		t.Fatalf("line %d detail %q", f.Line, f.Detail)
	}
	if f.Risk != algo.RiskCritical || !f.QuantumVulnerable {
		t.Fatalf("risk %v qv %v", f.Risk, f.QuantumVulnerable)
	}
}

func TestCodeLanguages(t *testing.T) {
	cases := []struct {
		name, src string
		want      []string
	}{
		{"app.py", "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\ndigest = hashlib.sha1(data)\n", []string{"RSA", "SHA-1"}},
		{"Crypto.java", `KeyPairGenerator g = KeyPairGenerator.getInstance("EC");` + "\n" + `Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");` + "\n" + `Cipher d = Cipher.getInstance("DESede/CBC/PKCS5Padding");`, []string{"ECDSA", "AES-ECB", "3DES"}},
		{"Sign.kt", `val s = Signature.getInstance("SHA1withRSA")`, []string{"RSA", "SHA-1"}},
		{"index.ts", "const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\nconst c = crypto.createCipheriv('aes-128-ecb', key, null);\ncrypto.createHash('md5');", []string{"RSA", "AES-128-ECB", "MD5"}},
		{"tls.c", "RSA *r = RSA_generate_key(2048, RSA_F4, NULL, NULL);\nEVP_EncryptInit_ex(ctx, EVP_des_ede3_cbc(), NULL, k, iv);\n", []string{"RSA", "3DES"}},
		{"Crypto.cs", "using var rsa = RSA.Create(2048);\nvar md5 = MD5.Create();\n", []string{"RSA", "MD5"}},
		{"main.rs", "let key = RsaPrivateKey::new(&mut rng, 2048)?;\n", []string{"RSA"}},
	}
	for _, c := range cases {
		f := codeFinding(t, c.name, c.src)
		for _, w := range c.want {
			if !hasAlgo(f, w) {
				t.Errorf("%s: missing %s in %v", c.name, w, f.Algorithms)
			}
		}
	}
}

func TestCodePostQuantumIsInventoriedNotFlagged(t *testing.T) {
	f := codeFinding(t, "kem.go", "dk, _ := mlkem.GenerateKey768()\n")
	if f.Risk != algo.RiskNone || f.QuantumVulnerable || !hasAlgo(f, "ML-KEM") {
		t.Fatalf("ML-KEM usage: %+v", f)
	}
}

func TestCodeIgnoresUnrelatedAndOtherLanguages(t *testing.T) {
	if f := Detect("main.go", []byte("package main\nfunc main() { println(\"rsa\") }\n"), Options{}); f != nil {
		t.Fatalf("plain Go detected: %+v", f)
	}
	// Java rules do not fire on a Python file and vice versa.
	if f := Detect("x.py", []byte(`Cipher.getInstance("DES")`), Options{}); f != nil {
		t.Fatalf("java rule fired on python: %+v", f)
	}
	if f := Detect("notes.txt", []byte("rsa.GenerateKey("), Options{}); f != nil {
		t.Fatalf("non-source file scanned as code: %+v", f)
	}
	if f := Detect("main.go", []byte("k, _ := rsa.GenerateKey(r, 2048)"), Options{NoCode: true}); f != nil {
		t.Fatal("NoCode ignored")
	}
}

func TestHardcodedKeyInSource(t *testing.T) {
	src := "const key = `-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n-----END RSA PRIVATE KEY-----`\n"
	f := Detect("keys.go", []byte(src), Options{})
	if f == nil || f.Risk < algo.RiskHigh || !strings.Contains(f.Advice, "embedded in source") || !hasAlgo(f, "RSA") {
		t.Fatalf("hardcoded key in source: %+v", f)
	}
}
