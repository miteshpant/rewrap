package srcan

import (
	"reflect"
	"strings"
	"testing"
)

func names(hits []Hit) []string {
	var out []string
	for _, h := range hits {
		out = append(out, h.Names...)
	}
	return out
}

func TestInventory(t *testing.T) {
	cases := []struct {
		lang, name, src string
		want            []string
	}{
		// Go
		{"go", "alias and constant size", "package p\nimport (\n\tcr \"crypto/rand\"\n\tr \"crypto/rsa\"\n)\nconst bits = 1024\nfunc k() { r.GenerateKey(cr.Reader, bits) }\n", []string{"RSA-1024"}},
		{"go", "curve from the argument", "package p\nimport (\"crypto/ecdsa\"; \"crypto/elliptic\"; \"crypto/rand\")\nfunc k() { ecdsa.GenerateKey(elliptic.P224(), rand.Reader) }\n", []string{"ECDSA-P224"}},
		{"go", "comment and string only", "package p\n// rsa.GenerateKey(rand.Reader, 2048) is how keys used to be made\nvar doc = \"call rsa.GenerateKey(rand.Reader, 1024)\"\n", nil},
		{"go", "unrelated package named rsa", "package p\nimport \"example.com/acme/rsa\"\nfunc k() { rsa.GenerateKey(nil, 1) }\n", nil},
		{"go", "references", "package p\nimport (\"crypto/tls\"; \"crypto/x509\")\nvar c = tls.Config{MinVersion: tls.VersionTLS10}\nvar a = x509.SHA1WithRSA\n", []string{"TLS 1.0", "SHA-1"}},
		{"go", "ML-KEM", "package p\nimport \"crypto/mlkem\"\nfunc k() { mlkem.GenerateKey1024() }\n", []string{"ML-KEM-1024"}},
		{"go", "function taken as a value", "package p\nimport (\"crypto/rsa\"; \"crypto/sha256\"; \"crypto/rand\")\nvar enc = rsa.EncryptOAEP\nfunc w(p *rsa.PublicKey, m []byte) ([]byte, error) { return enc(sha256.New(), rand.Reader, p, m, nil) }\n", []string{"RSA-OAEP"}},
		{"go", "function passed as an argument", "package p\nimport \"crypto/rsa\"\nfunc use(f any) {}\nfunc k() { use(rsa.SignPKCS1v15) }\n", []string{"RSA"}},
		{"go", "types are not uses", "package p\nimport \"crypto/rsa\"\nvar k *rsa.PrivateKey\nvar o = rsa.PSSOptions{}\nfunc f(p []rsa.PublicKey) {}\n", nil},
		// Python
		{"python", "keyword size", "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n", []string{"RSA-1024"}},
		{"python", "PyCryptodome alias and constant", "from Crypto.PublicKey import RSA as R\nBITS = 3072\nkey = R.generate(BITS)\n", []string{"RSA-3072"}},
		{"python", "curve", "from cryptography.hazmat.primitives.asymmetric import ec\nk = ec.generate_private_key(ec.SECP384R1())\n", []string{"ECDSA-P384"}},
		{"python", "ECB mode", "from Crypto.Cipher import AES\nc = AES.new(key, AES.MODE_ECB)\nd = AES.new(key, AES.MODE_GCM)\n", []string{"AES-ECB"}},
		{"python", "docstring and comment", "def f():\n    \"\"\"Example: rsa.generate_private_key(public_exponent=65537, key_size=2048)\"\"\"\n    # hashlib.md5(data)\n    return 1\n", nil},
		{"python", "hashlib.new", "import hashlib\nh = hashlib.new('sha1')\nh2 = hashlib.new('sha256')\n", []string{"SHA-1"}},
		{"python", "a function named generate_private_key", "def generate_private_key(n):\n    return n\n", nil},
		// Java
		{"java", "generator size from a constant", "import java.security.KeyPairGenerator;\nclass K {\n  static final int KEY_BITS = 1024;\n  void k() throws Exception {\n    KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\n    g.initialize(KEY_BITS);\n  }\n}\n", []string{"RSA-1024"}},
		{"java", "EC curve spec", "class K { void k() throws Exception {\n  KeyPairGenerator g = KeyPairGenerator.getInstance(\"EC\");\n  g.initialize(new ECGenParameterSpec(\"secp521r1\"));\n} }\n", []string{"ECDSA-P521"}},
		{"java", "cipher transformation constant", "class C { static final String T = \"AES/ECB/PKCS5Padding\";\n void c() throws Exception { Cipher.getInstance(T); } }\n", []string{"AES-ECB"}},
		{"java", "block comment", "class C {\n/* KeyPairGenerator.getInstance(\"RSA\"); */\nvoid c() {}\n}\n", nil},
		{"java", "text block", "class C { String doc = \"\"\"\n  Cipher.getInstance(\"DES\")\n  \"\"\"; }\n", nil},
		{"java", "signature", "class S { void s() throws Exception { Signature.getInstance(\"SHA1withRSA\"); } }\n", []string{"RSA signature", "SHA-1"}},
		// JavaScript / TypeScript
		{"js", "destructured require", "const { generateKeyPairSync } = require('node:crypto');\nconst k = generateKeyPairSync('rsa', { modulusLength: 1024 });\n", []string{"RSA-1024"}},
		{"js", "curve", "import * as c from 'crypto';\nc.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });\n", []string{"ECDSA-P384"}},
		{"js", "WebCrypto RSA size", "await crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 4096, publicExponent: e, hash: 'SHA-256' }, true, ['encrypt']);\n", []string{"RSA-4096"}},
		{"js", "WebCrypto ECDSA", "const alg = { name: 'ECDSA', namedCurve: 'P-256' };\n", []string{"ECDSA-P256"}},
		{"js", "template literal and comment", "// crypto.createCipheriv('des-ede3-cbc', k, iv)\nconst help = `use createCipheriv('rc4', key) never`;\n", nil},
		{"js", "cipher", "const crypto = require('crypto');\ncrypto.createCipheriv('aes-128-ecb', key, null);\n", []string{"AES-128-ECB"}},
	}
	for _, c := range cases {
		got := names(Analyze(c.lang, c.src))
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s / %s: got %v, want %v", c.lang, c.name, got, c.want)
		}
	}
}

func TestLexer(t *testing.T) {
	toks := Lex("python", "x = rb'\\x00' + \"\"\"a\n'b'\"\"\" # c\ny = 1_000\n")
	var kinds []string
	for _, tk := range toks {
		kinds = append(kinds, map[Kind]string{Ident: "I", Number: "N", String: "S", Punct: "P"}[tk.Kind]+":"+tk.Text)
	}
	want := "I:x P:= S:\\x00 P:+ S:a\n'b' I:y P:= N:1_000"
	if got := strings.Join(kinds, " "); got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	if toks[2].Prefix != "rb" || toks[len(toks)-1].Line != 3 {
		t.Fatalf("prefix %q line %d", toks[2].Prefix, toks[len(toks)-1].Line)
	}
	if v, ok := IntValue("0x400"); !ok || v != 1024 {
		t.Fatal("hex")
	}
	// Unterminated strings and comments end the file, never hang.
	for _, s := range []string{"'abc", "/* x", "\"\"\"x", "`x"} {
		Lex("js", s)
		Lex("python", s)
		Lex("java", s)
	}
}

func TestGapRules(t *testing.T) {
	cases := []struct {
		lang, src string
		want      []string
	}{
		{"js", "const crypto = require('crypto')\nconst out = crypto.privateDecrypt(key, buf)\n", []string{"RSA"}},
		{"js", "const { publicEncrypt } = require('crypto')\npublicEncrypt(key, buf)\n", []string{"RSA"}},
		{"js", "const crypto = require('crypto')\nconst s = crypto.createSign('sha256')\n", []string{GenericSignature}},
		{"js", "const crypto = require('crypto')\nconst s = crypto.createSign('RSA-SHA256')\n", []string{"RSA signature"}},
		{"js", "const crypto = require('crypto')\ncrypto.generateKeyPairSync(type)\n", []string{GenericKeyPair}},
		{"js", "import { generateKeyPair } from 'jose'\nconst k = await generateKeyPair('ES256')\n", []string{"ECDSA-P256"}},
		{"java", "import java.security.KeyPairGenerator;\nclass A { void f() throws Exception {\nKeyPairGenerator g = KeyPairGenerator.getInstance(KeyType.EC);\ng.generateKeyPair();\n}}\n", []string{"ECDSA"}},
		{"java", "import java.security.KeyPairGenerator;\nclass A { void f(String alg) throws Exception {\nKeyPairGenerator g = KeyPairGenerator.getInstance(alg);\n}}\n", []string{GenericKeyPair}},
		{"java", "class A { KeyPair k() { return CertGenUtils.generateKeyPair(2048); } }\n", []string{GenericKeyPair}},
		{"java", "import cn.hutool.crypto.SecureUtil;\nclass A { void f() { SecureUtil.generateKeyPair(\"RSA\"); } }\n", []string{"RSA"}},
		{"java", "import org.bouncycastle.crypto.generators.RSAKeyPairGenerator;\nclass A { void f() { new RSAKeyPairGenerator(); } }\n", []string{"RSA"}},
		{"go", "package ecdh\nimport \"crypto/internal/fips140/ecdh\"\nfunc f() { ecdh.P256() }\n", []string{"ECDH-P256"}},
		{"go", "package x\nimport \"golang.org/x/crypto/ed25519\"\nfunc f() { ed25519.GenerateKey(nil) }\n", []string{"Ed25519"}},
	}
	for _, c := range cases {
		var got []string
		for _, h := range Analyze(c.lang, c.src) {
			got = append(got, h.Names...)
		}
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("%s %q\n got %v\nwant %v", c.lang, c.src, got, c.want)
		}
	}
}

// Symmetric WebCrypto keys and a declared method are not findings.
func TestGapRulesPrecision(t *testing.T) {
	for _, c := range []struct{ lang, src string }{
		{"js", "await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt'])\n"},
		{"js", "await subtle.generateKey({name: 'HMAC', hash: 'SHA-256'}, false, ['sign'])\n"},
		{"java", "class A { public KeyPair generateKeyPair(SecureRandom r) { return null; } }\n"},
		{"js", "// crypto.privateDecrypt(key, buf) in a comment\nconst s = 'publicEncrypt(x)'\n"},
	} {
		if h := Analyze(c.lang, c.src); len(h) != 0 {
			t.Errorf("%s %q: %+v", c.lang, c.src, h)
		}
	}
}
