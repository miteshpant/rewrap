// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"fmt"
	"text/template"
)

// Signature tasks: code that signs with Ed25519 or ECDSA moves to a hybrid
// of Ed25519 and ML-DSA-65. A hybrid signature holds while either does,
// so the hidden tests check that a change to either half is refused.

type sigVars struct {
	Mod, Class, Pub, Sign, Verify string
	Alg                           string // ed25519, P256, P384
}

var pySigTmpl = template.Must(template.New("pysig").Parse(`"""Sign and verify release manifests."""

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import {{if eq .Alg "ed25519"}}ed25519{{else}}ec{{end}}


class {{.Class}}:
    def __init__(self):
{{- if eq .Alg "ed25519"}}
        self._key = ed25519.Ed25519PrivateKey.generate()
{{- else}}
        self._key = ec.generate_private_key(ec.SECP{{if eq .Alg "P256"}}256R1{{else}}384R1{{end}}())
{{- end}}

    def {{.Pub}}(self):
        return self._key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

    def {{.Sign}}(self, message):
{{- if eq .Alg "ed25519"}}
        return self._key.sign(message)
{{- else}}
        return self._key.sign(message, ec.ECDSA(hashes.SHA{{if eq .Alg "P256"}}256{{else}}384{{end}}()))
{{- end}}


def {{.Verify}}(public, message, signature):
    key = serialization.load_der_public_key(public)
    try:
{{- if eq .Alg "ed25519"}}
        key.verify(signature, message)
{{- else}}
        key.verify(signature, message, ec.ECDSA(hashes.SHA{{if eq .Alg "P256"}}256{{else}}384{{end}}()))
{{- end}}
    except InvalidSignature:
        return False
    return True
`))

var pySigSolution = template.Must(template.New("pysigsol").Parse(`"""Sign and verify release manifests: a hybrid of Ed25519 and ML-DSA-65.
A signature is valid only if both halves verify, so it holds while either
algorithm does."""

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey

_ED_PUB, _ED_SIG = 32, 64
_ML_PUB, _ML_SIG = 1952, 3309


class {{.Class}}:
    def __init__(self):
        self._ed = Ed25519PrivateKey.generate()
        self._ml = MLDSA65PrivateKey.generate()

    def {{.Pub}}(self):
        return self._ed.public_key().public_bytes_raw() + self._ml.public_key().public_bytes_raw()

    def {{.Sign}}(self, message):
        return self._ed.sign(message) + self._ml.sign(message)


def {{.Verify}}(public, message, signature):
    if len(public) != _ED_PUB + _ML_PUB or len(signature) != _ED_SIG + _ML_SIG:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(public[:_ED_PUB]).verify(signature[:_ED_SIG], message)
        MLDSA65PublicKey.from_public_bytes(public[_ED_PUB:]).verify(signature[_ED_SIG:], message)
    except (InvalidSignature, ValueError):
        return False
    return True
`))

var pySigVisible = template.Must(template.New("pysigvis").Parse(`import unittest

from {{.Mod}} import {{.Class}}, {{.Verify}}


class SignVerify(unittest.TestCase):
    def test_sign_verify(self):
        s = {{.Class}}()
        self.assertTrue({{.Verify}}(s.{{.Pub}}(), b"release 1.0", s.{{.Sign}}(b"release 1.0")))
        self.assertFalse({{.Verify}}(s.{{.Pub}}(), b"release 1.1", s.{{.Sign}}(b"release 1.0")))


if __name__ == "__main__":
    unittest.main()
`))

var pySigHidden = template.Must(template.New("pysighid").Parse(`import unittest

from {{.Mod}} import {{.Class}}, {{.Verify}}


def _flip(b, i):
    b = bytearray(b)
    b[i] ^= 1
    return bytes(b)


class Hidden(unittest.TestCase):
    def test_properties(self):
        a, b = {{.Class}}(), {{.Class}}()
        msg = b"manifest sha256:abc"
        sig = a.{{.Sign}}(msg)
        self.assertTrue({{.Verify}}(a.{{.Pub}}(), msg, sig))
        self.assertFalse({{.Verify}}(b.{{.Pub}}(), msg, sig), "another key verified it")
        self.assertFalse({{.Verify}}(a.{{.Pub}}(), msg, _flip(sig, 0)), "a change at the start was accepted")
        self.assertFalse({{.Verify}}(a.{{.Pub}}(), msg, _flip(sig, len(sig) - 1)), "a change at the end was accepted")
        self.assertFalse({{.Verify}}(a.{{.Pub}}(), msg, sig[:-1]), "a truncated signature was accepted")
        self.assertGreater(len(sig), 1000, "no post-quantum signature in it")
        try:
            ok = {{.Verify}}(b"not a key", msg, sig)
        except Exception:
            ok = False
        self.assertFalse(ok, "a bad key verified it")


if __name__ == "__main__":
    unittest.main()
`))

var jsSigTmpl = template.Must(template.New("jssig").Parse(`'use strict';
// Sign and verify release manifests.
const crypto = require('node:crypto');

class {{.Class}} {
  constructor() {
    const { publicKey, privateKey } = crypto.generateKeyPairSync({{if eq .Alg "ed25519"}}'ed25519'{{else}}'ec', { namedCurve: '{{if eq .Alg "P256"}}P-256{{else}}P-384{{end}}' }{{end}});
    this.key = privateKey;
    this.pub = publicKey;
  }

  {{.Pub}}() {
    return this.pub.export({ type: 'spki', format: 'der' });
  }

  {{.Sign}}(message) {
    return crypto.sign({{if eq .Alg "ed25519"}}null{{else}}'sha256'{{end}}, message, this.key);
  }
}

function {{.Verify}}(publicDer, message, signature) {
  const key = crypto.createPublicKey({ key: publicDer, format: 'der', type: 'spki' });
  return crypto.verify({{if eq .Alg "ed25519"}}null{{else}}'sha256'{{end}}, message, key, signature);
}

module.exports = { {{.Class}}, {{.Verify}} };
`))

var jsSigSolution = template.Must(template.New("jssigsol").Parse(`'use strict';
// Sign and verify release manifests: a hybrid of Ed25519 and ML-DSA-65.
// A signature is valid only if both halves verify. Node.js 24.7 or later.
const crypto = require('node:crypto');

const ED_SIG = 64;

class {{.Class}} {
  constructor() {
    this.ed = crypto.generateKeyPairSync('ed25519');
    this.ml = crypto.generateKeyPairSync('ml-dsa-65');
  }

  {{.Pub}}() {
    const e = this.ed.publicKey.export({ type: 'spki', format: 'der' });
    const m = this.ml.publicKey.export({ type: 'spki', format: 'der' });
    const n = Buffer.alloc(4);
    n.writeUInt32BE(e.length);
    return Buffer.concat([n, e, m]);
  }

  {{.Sign}}(message) {
    return Buffer.concat([crypto.sign(null, message, this.ed.privateKey), crypto.sign(null, message, this.ml.privateKey)]);
  }
}

function {{.Verify}}(publicKey, message, signature) {
  try {
    const n = publicKey.readUInt32BE(0);
    const ed = crypto.createPublicKey({ key: publicKey.subarray(4, 4 + n), format: 'der', type: 'spki' });
    const ml = crypto.createPublicKey({ key: publicKey.subarray(4 + n), format: 'der', type: 'spki' });
    if (ed.asymmetricKeyType !== 'ed25519' || ml.asymmetricKeyType !== 'ml-dsa-65' || signature.length <= ED_SIG) return false;
    return crypto.verify(null, message, ed, signature.subarray(0, ED_SIG)) &&
      crypto.verify(null, message, ml, signature.subarray(ED_SIG));
  } catch {
    return false;
  }
}

module.exports = { {{.Class}}, {{.Verify}} };
`))

var jsSigVisible = template.Must(template.New("jssigvis").Parse(`'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { {{.Class}}, {{.Verify}} } = require('./{{.Mod}}.js');

test('sign and verify', () => {
  const s = new {{.Class}}();
  const m = Buffer.from('release 1.0');
  assert.ok({{.Verify}}(s.{{.Pub}}(), m, s.{{.Sign}}(m)));
  assert.ok(!{{.Verify}}(s.{{.Pub}}(), Buffer.from('release 1.1'), s.{{.Sign}}(m)));
});
`))

var jsSigHidden = template.Must(template.New("jssighid").Parse(`'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { {{.Class}}, {{.Verify}} } = require('./{{.Mod}}.js');

const flip = (b, i) => { const c = Buffer.from(b); c[i] ^= 1; return c; };

test('hidden properties', () => {
  const a = new {{.Class}}();
  const b = new {{.Class}}();
  const m = Buffer.from('manifest sha256:abc');
  const sig = a.{{.Sign}}(m);
  assert.ok({{.Verify}}(a.{{.Pub}}(), m, sig));
  assert.ok(!{{.Verify}}(b.{{.Pub}}(), m, sig), 'another key verified it');
  assert.ok(!{{.Verify}}(a.{{.Pub}}(), m, flip(sig, 0)), 'a change at the start was accepted');
  assert.ok(!{{.Verify}}(a.{{.Pub}}(), m, flip(sig, sig.length - 1)), 'a change at the end was accepted');
  assert.ok(!{{.Verify}}(a.{{.Pub}}(), m, sig.subarray(0, sig.length - 1)), 'a truncated signature was accepted');
  assert.ok(sig.length > 1000, 'no post-quantum signature in it');
  let ok = false;
  try { ok = {{.Verify}}(Buffer.from('not a key'), m, sig); } catch {}
  assert.ok(!ok);
});
`))

var goSigTmpl = template.Must(template.New("gosig").Parse(`package {{.Mod}}

import (
{{- if eq .Alg "ed25519"}}
	"crypto/ed25519"
	"crypto/rand"
{{- else}}
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
{{- end}}
)

// {{.Class}} signs release manifests.
{{- if eq .Alg "ed25519"}}
type {{.Class}} struct{ key ed25519.PrivateKey }

// New{{.Class}} makes a new key.
func New{{.Class}}() (*{{.Class}}, error) {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	return &{{.Class}}{key: k}, err
}

// {{.Pub}} is the key verifiers use.
func (s *{{.Class}}) {{.Pub}}() []byte { return s.key.Public().(ed25519.PublicKey) }

// {{.Sign}} signs a message.
func (s *{{.Class}}) {{.Sign}}(message []byte) ([]byte, error) { return ed25519.Sign(s.key, message), nil }

// {{.Verify}} reports whether signature is valid for message under public.
func {{.Verify}}(public, message, signature []byte) bool {
	return len(public) == ed25519.PublicKeySize && ed25519.Verify(public, message, signature)
}
{{- else}}
type {{.Class}} struct{ key *ecdsa.PrivateKey }

// New{{.Class}} makes a new key.
func New{{.Class}}() (*{{.Class}}, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return &{{.Class}}{key: k}, err
}

// {{.Pub}} is the key verifiers use.
func (s *{{.Class}}) {{.Pub}}() []byte {
	b, _ := x509.MarshalPKIXPublicKey(&s.key.PublicKey)
	return b
}

// {{.Sign}} signs a message.
func (s *{{.Class}}) {{.Sign}}(message []byte) ([]byte, error) {
	h := sha256.Sum256(message)
	return ecdsa.SignASN1(rand.Reader, s.key, h[:])
}

// {{.Verify}} reports whether signature is valid for message under public.
func {{.Verify}}(public, message, signature []byte) bool {
	k, err := x509.ParsePKIXPublicKey(public)
	if err != nil {
		return false
	}
	pk, ok := k.(*ecdsa.PublicKey)
	if !ok {
		return false
	}
	h := sha256.Sum256(message)
	return ecdsa.VerifyASN1(pk, h[:], signature)
}
{{- end}}
`))

var goSigSolution = template.Must(template.New("gosigsol").Parse(`package {{.Mod}}

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
)

// {{.Class}} signs release manifests with a hybrid of Ed25519 and
// ML-DSA-65 (Go 1.27 or later). A signature is valid only if both halves
// verify, so it holds while either algorithm does.
type {{.Class}} struct {
	ed ed25519.PrivateKey
	ml *mldsa.PrivateKey
}

// New{{.Class}} makes a new key pair.
func New{{.Class}}() (*{{.Class}}, error) {
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ml, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, err
	}
	return &{{.Class}}{ed: ed, ml: ml}, nil
}

// {{.Pub}} is the key verifiers use: Ed25519 then ML-DSA-65.
func (s *{{.Class}}) {{.Pub}}() []byte {
	return append(append([]byte{}, s.ed.Public().(ed25519.PublicKey)...), s.ml.PublicKey().Bytes()...)
}

// {{.Sign}} signs a message with both keys.
func (s *{{.Class}}) {{.Sign}}(message []byte) ([]byte, error) {
	m, err := s.ml.Sign(rand.Reader, message, nil)
	if err != nil {
		return nil, err
	}
	return append(ed25519.Sign(s.ed, message), m...), nil
}

// {{.Verify}} reports whether both halves of signature are valid.
func {{.Verify}}(public, message, signature []byte) bool {
	p := mldsa.MLDSA65()
	if len(public) != ed25519.PublicKeySize+p.PublicKeySize() || len(signature) != ed25519.SignatureSize+p.SignatureSize() {
		return false
	}
	pk, err := mldsa.NewPublicKey(p, public[ed25519.PublicKeySize:])
	if err != nil {
		return false
	}
	return ed25519.Verify(public[:ed25519.PublicKeySize], message, signature[:ed25519.SignatureSize]) &&
		mldsa.Verify(pk, message, signature[ed25519.SignatureSize:], nil) == nil
}
`))

var goSigVisible = template.Must(template.New("gosigvis").Parse(`package {{.Mod}}

import "testing"

func TestSignVerify(t *testing.T) {
	s, err := New{{.Class}}()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := s.{{.Sign}}([]byte("release 1.0"))
	if err != nil || !{{.Verify}}(s.{{.Pub}}(), []byte("release 1.0"), sig) || {{.Verify}}(s.{{.Pub}}(), []byte("release 1.1"), sig) {
		t.Fatal("sign and verify")
	}
}
`))

var goSigHidden = template.Must(template.New("gosighid").Parse(`package {{.Mod}}

import "testing"

func TestHidden{{.Class}}(t *testing.T) {
	a, _ := New{{.Class}}()
	b, _ := New{{.Class}}()
	msg := []byte("manifest sha256:abc")
	sig, err := a.{{.Sign}}(msg)
	if err != nil || !{{.Verify}}(a.{{.Pub}}(), msg, sig) {
		t.Fatal("does not verify")
	}
	flip := func(i int) []byte { c := append([]byte{}, sig...); c[i] ^= 1; return c }
	switch {
	case {{.Verify}}(b.{{.Pub}}(), msg, sig):
		t.Fatal("another key verified it")
	case {{.Verify}}(a.{{.Pub}}(), msg, flip(0)):
		t.Fatal("a change at the start was accepted")
	case {{.Verify}}(a.{{.Pub}}(), msg, flip(len(sig)-1)):
		t.Fatal("a change at the end was accepted")
	case {{.Verify}}(a.{{.Pub}}(), msg, sig[:len(sig)-1]):
		t.Fatal("a truncated signature was accepted")
	case len(sig) < 1000:
		t.Fatal("no post-quantum signature in it")
	case {{.Verify}}([]byte("not a key"), msg, sig):
		t.Fatal("a bad key verified it")
	}
}
`))

func sigTasks() []spec {
	var s []spec
	for i, c := range []sigVars{
		{"release", "Signer", "public_bytes", "sign", "verify", "ed25519"},
		{"manifest", "Publisher", "public_key_bytes", "sign_manifest", "verify_manifest", "P256"},
		{"audit", "Notary", "public_bytes", "attest", "check", "P384"},
		{"updates", "Vendor", "public_bytes", "sign_update", "verify_update", "ed25519"},
	} {
		file := c.Mod + ".py"
		req := "cryptography>=47\n"
		s = append(s, spec{
			task: Task{ID: fmt.Sprintf("sig-py-%02d", i+1), Type: "signature", Platform: "python", Title: fmt.Sprintf("Python: %s signatures (module %s)", c.Alg, c.Mod), Finding: Finding{Path: file},
				Checks: []Check{{Kind: "rescan"}, {Kind: "py_test"}, {Kind: "no_new_deps"}, {Kind: "tests_unchanged"}, {Kind: "max_changed_lines", Max: 300}}},
			repo:     map[string]string{file: renderAny(pySigTmpl, c), "test_" + c.Mod + ".py": renderAny(pySigVisible, c), "requirements.txt": req},
			solution: map[string]string{file: renderAny(pySigSolution, c), "test_" + c.Mod + ".py": renderAny(pySigVisible, c), "requirements.txt": req},
			hidden:   map[string]string{"test_" + c.Mod + "_hidden.py" + hiddenExt: renderAny(pySigHidden, c)},
		})
	}
	for i, c := range []sigVars{
		{"release", "Signer", "publicKey", "sign", "verify", "ed25519"},
		{"manifest", "Publisher", "exportPublic", "signManifest", "verifyManifest", "P256"},
		{"audit", "Notary", "publicKey", "attest", "check", "P384"},
	} {
		file := c.Mod + ".js"
		pkg := "{\n  \"name\": \"" + c.Mod + "\",\n  \"private\": true,\n  \"engines\": { \"node\": \">=24.7.0\" }\n}\n"
		s = append(s, spec{
			task: Task{ID: fmt.Sprintf("sig-js-%02d", i+1), Type: "signature", Platform: "node", Title: fmt.Sprintf("Node.js: %s signatures (module %s)", c.Alg, c.Mod), Finding: Finding{Path: file},
				Checks: []Check{{Kind: "rescan"}, {Kind: "node_test"}, {Kind: "no_new_deps"}, {Kind: "tests_unchanged"}, {Kind: "max_changed_lines", Max: 300}}},
			repo:     map[string]string{file: renderAny(jsSigTmpl, c), c.Mod + ".test.js": renderAny(jsSigVisible, c), "package.json": pkg},
			solution: map[string]string{file: renderAny(jsSigSolution, c), c.Mod + ".test.js": renderAny(jsSigVisible, c), "package.json": pkg},
			hidden:   map[string]string{c.Mod + ".hidden.test.js" + hiddenExt: renderAny(jsSigHidden, c)},
		})
	}
	for i, c := range []sigVars{
		{"release", "Signer", "PublicKey", "Sign", "Verify", "ed25519"},
		{"manifest", "Publisher", "Public", "SignManifest", "VerifyManifest", "P256"},
		{"updates", "Vendor", "PublicKey", "SignUpdate", "VerifyUpdate", "ed25519"},
	} {
		file := c.Mod + ".go"
		gomod := "module example.com/" + c.Mod + "\n\ngo 1.27\n"
		s = append(s, spec{
			task: Task{ID: fmt.Sprintf("sig-go-%02d", i+1), Type: "signature", Platform: "go-mldsa", Title: fmt.Sprintf("Go: %s signatures (package %s)", c.Alg, c.Mod), Finding: Finding{Path: file},
				Checks: []Check{{Kind: "rescan"}, {Kind: "go_test"}, {Kind: "stdlib_crypto"}, {Kind: "tests_unchanged"}, {Kind: "max_changed_lines", Max: 300}}},
			repo:     map[string]string{"go.mod": gomod, file: renderAny(goSigTmpl, c), c.Mod + "_test.go": renderAny(goSigVisible, c)},
			solution: map[string]string{"go.mod": gomod, file: renderAny(goSigSolution, c), c.Mod + "_test.go": renderAny(goSigVisible, c)},
			hidden:   map[string]string{c.Mod + "_hidden_test.go" + hiddenExt: renderAny(goSigHidden, c)},
		})
	}
	return s
}
