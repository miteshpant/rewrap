package srcan

import "testing"

// FuzzAnalyze: any source, in any of the four languages, is analyzed
// without panicking or hanging.
func FuzzAnalyze(f *testing.F) {
	for _, s := range []string{
		"package p\nimport r \"crypto/rsa\"\nfunc f() { r.GenerateKey(nil, 1024) }\n",
		"from Crypto.PublicKey import RSA as R\nR.generate(1024)\n'''x",
		"class A { void f() { KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(1024); } }",
		"const { generateKeyPairSync } = require('crypto'); generateKeyPairSync('rsa', { modulusLength: 1024 }); `x${",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, src string) {
		for _, lang := range []string{"go", "python", "java", "js"} {
			Analyze(lang, src)
		}
	})
}
