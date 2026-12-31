package scan

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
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
		// Go: using keys, not only generating them.
		{"enc.go", "ct, _ := rsa.EncryptPKCS1v15(rand.Reader, pub, msg)\n", []string{"RSA"}},
		{"oaep.go", "ct, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, msg, nil)\n", []string{"RSA-OAEP"}},
		{"sign.go", "s, _ := rsa.SignPSS(rand.Reader, k, crypto.SHA256, h, nil)\nok := ecdsa.VerifyASN1(pub, h, s)\n", []string{"RSA-PSS", "ECDSA"}},
		{"curve.go", "c := elliptic.P256()\nx, _ := x509.ParsePKCS1PrivateKey(der)\n", []string{"ECDSA", "RSA"}},
		{"ed.go", "sig := ed25519.Sign(priv, msg)\n", []string{"Ed25519"}},
		{"dsa.go", "dsa.GenerateParameters(&p, rand.Reader, dsa.L2048N256)\n", []string{"DSA"}},
		{"tls.go", "cfg := &tls.Config{MinVersion: tls.VersionTLS10}\n", []string{"TLS 1.0"}},
		// PHP, Ruby and Swift.
		{"crypto.php", "$k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA]);\n$c = openssl_encrypt($d, 'des-ede3-cbc', $key);\n$h = sha1($pw);\n", []string{"RSA", "3DES", "SHA-1"}},
		{"box.php", "$kp = sodium_crypto_box_keypair();\n$s = sodium_crypto_sign_keypair();\n", []string{"X25519", "Ed25519"}},
		{"crypto.rb", "key = OpenSSL::PKey::RSA.new(2048)\nec = OpenSSL::PKey::EC.generate('prime256v1')\nc = OpenSSL::Cipher.new('aes-128-ecb')\nd = Digest::MD5.hexdigest(x)\n", []string{"RSA", "ECDSA", "AES-128-ECB", "MD5"}},
		{"Keys.swift", "let k = P256.Signing.PrivateKey()\nlet a = Curve25519.KeyAgreement.PrivateKey()\nlet h = Insecure.SHA1.hash(data: d)\nlet attrs = [kSecAttrKeyType: kSecAttrKeyTypeRSA]\n", []string{"ECDSA", "X25519", "SHA-1", "RSA"}},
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

// QA SCAN-7: naming a PEM header is not a hardcoded key; a header followed
// by a key body is.
func TestHardcodedKeyNeedsABody(t *testing.T) {
	parse := "package p\n\nimport \"strings\"\n\nfunc isKey(s string) bool {\n\treturn strings.HasPrefix(s, \"-----BEGIN PRIVATE KEY-----\") || strings.HasPrefix(s, \"-----BEGIN RSA PRIVATE KEY-----\")\n}\n"
	if f := detectCode("pemparse.go", []byte(parse), Options{}); f != nil {
		t.Errorf("PEM-parsing code reported: %+v", f)
	}
	embedded := "package p\n\nconst key = `-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun\nVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u+qKhbwKfBstIs+bMY2Zkp18gnTxK\n-----END RSA PRIVATE KEY-----`\n"
	if f := detectCode("key.go", []byte(embedded), Options{}); f == nil {
		t.Error("an embedded key was missed")
	}
}

// A hybrid (classical key agreement and ML-KEM in one file) is not a
// quantum exposure; RSA, signatures, or X25519 alone still are.
func TestHybridKeyAgreementInCode(t *testing.T) {
	head := "package x\n\nimport (\n\t\"crypto/ecdh\"\n\t\"crypto/mlkem\"\n\t\"crypto/rsa\"\n\t\"crypto/ecdsa\"\n\t\"crypto/elliptic\"\n\t\"crypto/rand\"\n)\n\n"
	x := "func a() { k, _ := ecdh.X25519().GenerateKey(rand.Reader); _ = k }\n"
	m := "func b() { d, _ := mlkem.GenerateKey768(); _ = d }\n"
	r := "func c() { k, _ := rsa.GenerateKey(rand.Reader, 2048); _ = k }\n"
	s := "func d() { k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader); _ = k }\n"
	for _, c := range []struct {
		src string
		qv  bool
	}{
		{head + x + m, false},    // hybrid
		{head + x, true},         // X25519 alone
		{head + x + m + r, true}, // RSA beside the hybrid
		{head + x + m + s, true}, // an ECDSA signature beside it
	} {
		f := Detect("k.go", []byte(c.src), Options{})
		if f == nil || f.QuantumVulnerable != c.qv {
			t.Errorf("qv=%v wanted %v:\n%s\n%+v", f != nil && f.QuantumVulnerable, c.qv, c.src, f)
		}
	}
}

// The hybrid is recognised in Python, Node.js and Java too.
func TestHybridOtherLanguages(t *testing.T) {
	for name, src := range map[string]string{
		"wrap.py":   "from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey\nfrom cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey\n\ndef keys():\n    return X25519PrivateKey.generate(), MLKEM768PrivateKey.generate()\n",
		"wrap.js":   "const crypto = require('node:crypto');\nfunction keys() {\n  return [crypto.generateKeyPairSync('x25519'), crypto.generateKeyPairSync('ml-kem-768')];\n}\n",
		"Wrap.java": "import java.security.KeyPairGenerator;\nclass Wrap {\n  Object k() throws Exception { return new Object[]{KeyPairGenerator.getInstance(\"X25519\").generateKeyPair(), KeyPairGenerator.getInstance(\"ML-KEM-768\").generateKeyPair()}; }\n}\n",
	} {
		f := Detect(name, []byte(src), Options{})
		if f == nil || f.QuantumVulnerable {
			t.Errorf("%s: %+v", name, f)
		}
		alone := strings.NewReplacer("MLKEM768PrivateKey.generate()", "None", "generateKeyPairSync('ml-kem-768')", "null", "KeyPairGenerator.getInstance(\"ML-KEM-768\").generateKeyPair()", "null").Replace(src)
		if f := Detect(name, []byte(alone), Options{}); f == nil || !f.QuantumVulnerable {
			t.Errorf("%s without ML-KEM: %+v", name, f)
		}
	}
}

// Ed25519 or ECDSA beside ML-DSA is a hybrid signature; RSA never is.
func TestHybridSignatures(t *testing.T) {
	goSrc := "package x\n\nimport (\n\t\"crypto/ed25519\"\n\t\"crypto/mldsa\"\n\t\"crypto/rand\"\n)\n\nfunc k() {\n\ted25519.GenerateKey(rand.Reader)\n\tmldsa.GenerateKey(mldsa.MLDSA65())\n}\n"
	pySrc := "from cryptography.hazmat.primitives.asymmetric import ec\nfrom cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey\n\ndef keys():\n    return ec.generate_private_key(ec.SECP256R1()), MLDSA65PrivateKey.generate()\n"
	jsSrc := "const c = require('node:crypto');\nconst a = c.generateKeyPairSync('ed25519');\nconst b = c.generateKeyPairSync('ml-dsa-65');\n"
	for name, src := range map[string]string{"s.go": goSrc, "s.py": pySrc, "s.js": jsSrc} {
		if f := Detect(name, []byte(src), Options{}); f == nil || f.QuantumVulnerable {
			t.Errorf("%s hybrid: %+v", name, f)
		}
	}
	alone := strings.Replace(goSrc, "\tmldsa.GenerateKey(mldsa.MLDSA65())\n", "", 1)
	if f := Detect("s.go", []byte(alone), Options{}); f == nil || !f.QuantumVulnerable {
		t.Errorf("Ed25519 alone: %+v", f)
	}
	rsa := "package x\n\nimport (\n\t\"crypto/mldsa\"\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n\nfunc k() {\n\trsa.GenerateKey(rand.Reader, 2048)\n\tmldsa.GenerateKey(mldsa.MLDSA65())\n}\n"
	if f := Detect("s.go", []byte(rsa), Options{}); f == nil || !f.QuantumVulnerable {
		t.Errorf("RSA beside ML-DSA: %+v", f)
	}
}

// crypto.sign(null, …) takes its algorithm from the key: the file's own
// keys decide; an imported key may be classical.
func TestNodeSignNull(t *testing.T) {
	own := "const c = require('node:crypto');\nconst e = c.generateKeyPairSync('ed25519');\nconst m = c.generateKeyPairSync('ml-dsa-65');\nconst s = Buffer.concat([c.sign(null, d, e.privateKey), c.sign(null, d, m.privateKey)]);\n"
	if f := Detect("s.js", []byte(own), Options{}); f == nil || f.QuantumVulnerable {
		t.Errorf("own hybrid keys: %+v", f)
	}
	imported := "const c = require('node:crypto');\nconst k = c.createPrivateKey(pem);\nconst s = c.sign(null, d, k);\n"
	if f := Detect("s.js", []byte(imported), Options{}); f == nil || !f.QuantumVulnerable {
		t.Errorf("an imported key: %+v", f)
	}
	digest := "const c = require('node:crypto');\nconst m = c.generateKeyPairSync('ml-dsa-65');\nconst s = c.sign('sha256', d, k);\n"
	if f := Detect("s.js", []byte(digest), Options{}); f == nil || !f.QuantumVulnerable {
		t.Errorf("a digest name means RSA, ECDSA or DSA: %+v", f)
	}
}

// Bouncy Castle's ML-KEM beside the JDK's X25519 is a hybrid in Java.
func TestJavaBouncyCastleHybrid(t *testing.T) {
	src := "import java.security.KeyPairGenerator;\nimport org.bouncycastle.pqc.crypto.mlkem.*;\nclass W {\n  void k() throws Exception {\n    KeyPairGenerator.getInstance(\"X25519\").generateKeyPair();\n    MLKEMKeyPairGenerator g = new MLKEMKeyPairGenerator();\n    g.init(new MLKEMKeyGenerationParameters(null, MLKEMParameters.ml_kem_1024));\n    g.generateKeyPair();\n  }\n}\n"
	f := Detect("W.java", []byte(src), Options{})
	if f == nil || f.QuantumVulnerable || !strings.Contains(f.Detail, "ML-KEM-1024") {
		t.Fatalf("%+v", f)
	}
	alone := strings.Replace(strings.Replace(src, "    MLKEMKeyPairGenerator g = new MLKEMKeyPairGenerator();\n", "", 1), "    g.init(new MLKEMKeyGenerationParameters(null, MLKEMParameters.ml_kem_1024));\n    g.generateKeyPair();\n", "", 1)
	if f := Detect("W.java", []byte(alone), Options{}); f == nil || !f.QuantumVulnerable {
		t.Errorf("X25519 alone: %+v", f)
	}
}

// SCF-8, SCF-16: in the languages read with patterns (C, C#, PHP, Ruby,
// Swift, Rust), a comment is not code and text in a string is not a call:
// a comment naming ML-KEM does not make a file a hybrid, and a commented
// out call is not reported.
func TestPatternLanguagesSkipCommentsAndStrings(t *testing.T) {
	swift := "import CryptoKit\n// TODO: migrate to MLKEM768 someday\n/* MLKEM768 */\nlet k = P256.KeyAgreement.PrivateKey()\n"
	if f := Detect("a.swift", []byte(swift), Options{}); f == nil || !f.QuantumVulnerable || f.Labels["hybrid"] == "yes" {
		t.Errorf("a comment made a hybrid: %+v", f)
	}
	hybrid := "import CryptoKit\nlet m = try MLKEM768.PrivateKey()\nlet k = P256.KeyAgreement.PrivateKey()\n"
	if f := Detect("b.swift", []byte(hybrid), Options{}); f == nil || f.QuantumVulnerable {
		t.Errorf("a real hybrid: %+v", f)
	}
	c := "#include <openssl/rsa.h>\n/* RSA_generate_key_ex(rsa, 1024, e, NULL); */\n// MD5(x)\nconst char *doc = \"call RSA_generate_key_ex( to make keys\";\nint main(){ return 0; }\n"
	if f := Detect("x.c", []byte(c), Options{}); f != nil {
		t.Errorf("comments and strings reported: %+v", f)
	}
	if f := Detect("y.c", []byte(c+"void g(){ EVP_PKEY *p = EVP_PKEY_Q_keygen(NULL, NULL, \"RSA\", (size_t)1024); }\n"), Options{}); f == nil || f.Line != 6 {
		t.Errorf("a real call after comments: %+v", f)
	}
	for name, src := range map[string]string{
		"a.rb":  "# OpenSSL::PKey::RSA.new(1024)\n=begin\nOpenSSL::PKey::RSA.generate(512)\n=end\nputs 'OpenSSL::PKey::RSA.new'\n",
		"a.php": "<?php\n# openssl_pkey_new()\n// md5($x)\n/* sha1($x) */\necho 'openssl_pkey_new(';\n",
		"a.rs":  "// RsaPrivateKey::new(&mut rng, 1024)\nfn main() { let s = \"Md5::new(\"; }\n",
		"a.cs":  "// RSA.Create()\n/* MD5.Create() */\nclass A { string s = \"DES.Create()\"; }\n",
	} {
		if f := Detect(name, []byte(src), Options{}); f != nil {
			t.Errorf("%s: comments and strings reported: %+v", name, f)
		}
	}
}

// SCF-17: a made-up key body in code (a placeholder, a test string) is not
// a hardcoded key; a real one is.
func TestHardcodedKeyPlaceholder(t *testing.T) {
	for name, src := range map[string]string{
		"gen.pb.go": "package pb\nconst x = \"-----BEGIN RSA PRIVATE KEY-----\\nMIIEowIBAAKCAQEAtest0000000000000000000000000000000000000000\\n-----END RSA PRIVATE KEY-----\"\n",
		"a.py":      "KEY = '''-----BEGIN PRIVATE KEY-----\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n-----END PRIVATE KEY-----'''\n",
		"b.js":      "const k = `-----BEGIN PRIVATE KEY-----\nxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n-----END PRIVATE KEY-----`;\n",
	} {
		if f := detectCode(name, []byte(src), Options{}); f != nil {
			t.Errorf("%s: placeholder reported: %+v", name, f)
		}
	}
	real := "package p\nconst k = `" + string(rsaPEMBytes(t)) + "`\n"
	if f := detectCode("k.go", []byte(real), Options{}); f == nil || f.Labels["key_unencrypted"] != "yes" {
		t.Errorf("a real key: %+v", f)
	}
	escaped := "package p\nconst k = \"" + strings.ReplaceAll(string(rsaPEMBytes(t)), "\n", `\n`) + "\"\n"
	if f := detectCode("e.go", []byte(escaped), Options{}); f == nil || f.Labels["key_unencrypted"] != "yes" {
		t.Errorf("a real key with escaped newlines: %+v", f)
	}
}

func rsaPEMBytes(t *testing.T) []byte {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
}

// SCF-18: a dot import resolves unqualified calls, and CurvePreferences
// assigned outside the literal counts.
func TestGoDotImportAndAssignedCurves(t *testing.T) {
	dot := "package main\nimport (. \"crypto/rsa\"; \"crypto/rand\")\nfunc main() { k, _ := GenerateKey(rand.Reader, 1024); _ = k }\n"
	if f := Detect("dot.go", []byte(dot), Options{}); f == nil || !hasAlgo(f, "RSA-1024") {
		t.Errorf("dot import: %+v", f)
	}
	assigned := "package main\n\nimport \"crypto/tls\"\n\nfunc cfg() *tls.Config {\n\tc := &tls.Config{}\n\tc.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}\n\treturn c\n}\n"
	if f := Detect("a.go", []byte(assigned), Options{}); f == nil || f.Line != 7 || !hasAlgo(f, "X25519") {
		t.Errorf("assigned CurvePreferences: %+v", f)
	}
	ok := strings.Replace(assigned, "tls.X25519, ", "tls.X25519MLKEM768, tls.X25519, ", 1)
	if f := Detect("b.go", []byte(ok), Options{}); f != nil {
		t.Errorf("with X25519MLKEM768: %+v", f)
	}
}

// SCF-19: more libraries: paramiko, PyNaCl, PyJWT, node-forge,
// jsonwebtoken, OpenSSL DH and DSA, .NET DSA and RC2, Rust ring and des.
func TestMoreLibraries(t *testing.T) {
	for name, c := range map[string]struct{ src, want string }{
		"p.py": {"import paramiko\nk = paramiko.RSAKey.generate(1024)\n", "RSA-1024"},
		"n.py": {"from nacl.public import PrivateKey\nk = PrivateKey.generate()\n", "X25519"},
		"s.py": {"from nacl.signing import SigningKey\nk = SigningKey.generate()\n", "Ed25519"},
		"j.py": {"import jwt\nt = jwt.encode({'a': 1}, key, algorithm='RS256')\n", "RSA signature"},
		"f.js": {"const forge = require('node-forge');\nforge.pki.rsa.generateKeyPair({bits: 1024});\n", "RSA-1024"},
		"w.js": {"const jwt = require('jsonwebtoken');\njwt.sign(p, key, {algorithm: 'ES256'});\n", "ECDSA-P256"},
		"d.c":  {"int main(){ DH *dh = DH_new(); return 0; }\n", "Diffie-Hellman"},
		"b.c":  {"int main(){ const EVP_CIPHER *c = EVP_bf_cbc(); return 0; }\n", "Blowfish"},
		"x.cs": {"class A { void F() { var d = DSA.Create(); } }\n", "DSA"},
		"r.cs": {"class A { void F() { var r = new RC2CryptoServiceProvider(); } }\n", "RC2"},
		"r.rs": {"fn main(){ let k = RsaPrivateKey::new(&mut rng, 1024).unwrap(); }\n", "RSA-1024"},
		"g.rs": {"fn main(){ let r = ring::signature::RsaKeyPair::from_pkcs8(&d); }\n", "RSA"},
		"t.rs": {"fn main(){ let c = des::TdesEde3::new(&key); }\n", "3DES"},
	} {
		f := Detect(name, []byte(c.src), Options{})
		if f == nil || !hasAlgo(f, c.want) {
			t.Errorf("%s: want %s, got %+v", name, c.want, f)
		}
	}
	// HMAC tokens are not public-key cryptography.
	if f := Detect("h.py", []byte("import jwt\nt = jwt.encode({'a': 1}, key, algorithm='HS256')\n"), Options{}); f != nil {
		t.Errorf("HS256: %+v", f)
	}
}

// Review (exact line numbers): the finding's line is its riskiest call,
// not the first line naming any algorithm.
func TestCodeLineIsRiskiestCall(t *testing.T) {
	src := `package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
)

func main() {
	dk, _ := mlkem.GenerateKey768()
	_ = dk
	h := sha256.Sum256([]byte("x"))
	_ = h
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_ = k
}
`
	f := Detect("main.go", []byte(src), Options{})
	if f == nil {
		t.Fatal("no finding")
	}
	if f.Line != 16 {
		t.Errorf("line %d, want 16 (the ECDSA call); detail %s", f.Line, f.Detail)
	}
	if f.Labels["operation"] != "" {
		t.Errorf("a file with calls marked name-only: %v", f.Labels)
	}
}

// Review (algorithm named, no operation): a file that only names an
// algorithm (a constant), with no call, is marked; one with a call is not.
func TestCodeNamedOnly(t *testing.T) {
	named := Detect("keys.c", []byte("#include <openssl/evp.h>\nint kind = EVP_PKEY_RSA;\n"), Options{})
	if named == nil || named.Labels["operation"] != "none" || !strings.Contains(named.Detail, "no operation") {
		t.Fatalf("named only: %+v", named)
	}
	called := Detect("keys.c", []byte("#include <openssl/rsa.h>\nRSA *r = RSA_generate_key(2048, 65537, NULL, NULL);\n"), Options{})
	if called == nil || called.Labels["operation"] != "" {
		t.Fatalf("a call marked name-only: %+v", called)
	}
}

// Review PF-5: real uses are operations whatever the pattern captures; a
// compared or assigned constant is only a name.
func TestCodeOperationsAcrossLanguages(t *testing.T) {
	ops := map[string]string{
		"keys.rb":    "key = OpenSSL::PKey::RSA.new(2048)\n",
		"gen.rb":     "key = OpenSSL::PKey::RSA.generate(2048)\n",
		"digest.rb":  "h = Digest::MD5.hexdigest(data)\n",
		"keygen.c":   "EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);\nEVP_PKEY_keygen(ctx, &pkey);\n",
		"Crypto.cs":  "var rsa = new RSACryptoServiceProvider(2048);\n",
		"Keys.swift": "let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA]\nlet key = SecKeyCreateRandomKey(attrs as CFDictionary, nil)\n",
		"Sign.swift": "let k = P256.Signing.PrivateKey()\n",
	}
	for name, src := range ops {
		f := Detect(name, []byte(src), Options{})
		if f == nil {
			t.Errorf("%s: no finding", name)
			continue
		}
		if f.Labels["operation"] == "none" {
			t.Errorf("%s: a real use marked as a name only: %s", name, f.Detail)
		}
	}
	names := map[string]string{
		"cmp.c":    "int is_rsa(int t) { return (t == EVP_PKEY_RSA); }\n",
		"assign.c": "int kind = EVP_PKEY_RSA;\n",
	}
	for name, src := range names {
		if f := Detect(name, []byte(src), Options{}); f == nil || f.Labels["operation"] != "none" {
			t.Errorf("%s: a constant not marked as a name only: %+v", name, f)
		}
	}
}
