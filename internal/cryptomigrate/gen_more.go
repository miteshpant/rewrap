// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"fmt"
	"regexp"
	"strings"
	"text/template"
)

// ---------------------------------------------------------------- library

func pyNodeLibraryTasks() []spec {
	var s []spec
	py := []struct {
		title, path, src string
		pairs            []string
		keep             string
	}{
		{"requirements.txt pin", "requirements.txt", "requests==2.32.3\ncryptography==46.0.3\n", []string{"cryptography==46.0.3", "cryptography==47.0.0"}, "requests==2.32.3"},
		{"compatible release", "requirements.txt", "flask>=3\ncryptography~=45.0\n", []string{"cryptography~=45.0", "cryptography~=47.0"}, "flask>=3"},
		{"extras and a marker", "requirements-prod.txt", "cryptography[ssh]==44.0.2 ; python_version >= \"3.9\"\n", []string{"==44.0.2", "==47.0.0"}, "[ssh]"},
		{"PEP 621 dependencies", "pyproject.toml", "[project]\nname = \"svc\"\ndependencies = [\n  \"httpx>=0.27\",\n  \"cryptography==45.0.7\",\n]\n", []string{"cryptography==45.0.7", "cryptography==47.0.0"}, "httpx>=0.27"},
		{"Poetry caret", "pyproject.toml", "[tool.poetry.dependencies]\npython = \"^3.11\"\ncryptography = \"^46.0\"\n", []string{"cryptography = \"^46.0\"", "cryptography = \"^47.0\""}, "python = \"^3.11\""},
		{"Pipfile with extras", "Pipfile", "[packages]\ncryptography = {version = \"==46.0.1\", extras = [\"ssh\"]}\nrequests = \"*\"\n", []string{"==46.0.1", "==47.0.0"}, "requests = \"*\""},
		{"constraints file", "constraints.txt", "cryptography==43.0.3\nurllib3==2.2.2\n", []string{"cryptography==43.0.3", "cryptography==47.0.0"}, "urllib3==2.2.2"},
		{"Poetry table", "pyproject.toml", "[tool.poetry.dependencies]\ncryptography = { version = \"~46.0.2\" }\n", []string{"~46.0.2", "~47.0.0"}, "[tool.poetry.dependencies]"},
	}
	for i, c := range py {
		s = append(s, spec{
			task: Task{ID: fmt.Sprintf("lib-python-%02d", i+1), Type: "library", Platform: "python", Title: "Python cryptography: " + c.title, Finding: Finding{Path: c.path},
				Checks: []Check{{Kind: "rescan"}, {Kind: "versions", Path: c.path}, {Kind: "keep", Path: c.path, Text: []string{c.keep}}, {Kind: "max_changed_lines", Max: 2}}},
			repo: map[string]string{c.path: c.src}, solution: map[string]string{c.path: replaceAll(c.src, c.pairs...)},
		})
	}
	node := []struct {
		title, path, src string
		pairs            []string
		keep             string
	}{
		{"engines >=18", "package.json", "{\n  \"name\": \"svc\",\n  \"version\": \"1.0.0\",\n  \"engines\": {\n    \"node\": \">=18\"\n  }\n}\n", []string{"\">=18\"", "\">=22.20.0\""}, "\"name\": \"svc\""},
		{"engines caret on 22", "package.json", "{\"name\": \"api\", \"engines\": {\"npm\": \">=10\", \"node\": \"^22.11.0\"}}\n", []string{"^22.11.0", "^22.20.0"}, "\"npm\": \">=10\""},
		{"engines on 24 before OpenSSL 3.5", "package.json", "{\"name\": \"edge\", \"engines\": {\"node\": \">=24.1.0\"}}\n", []string{">=24.1.0", ">=24.5.0"}, "\"name\": \"edge\""},
		{"engines on 23", "package.json", "{\"engines\": {\"node\": \"~23.6.0\"}, \"private\": true}\n", []string{"~23.6.0", "~24.5.0"}, "\"private\": true"},
		{".nvmrc with v", ".nvmrc", "v20.11.1\n", []string{"v20.11.1", "v22.20.0"}, ""},
		{".nvmrc major only", ".nvmrc", "18\n", []string{"18", "22.20.0"}, ""},
		{".node-version", ".node-version", "24.4.0\n", []string{"24.4.0", "24.5.0"}, ""},
	}
	for i, c := range node {
		keep := []Check{}
		if c.keep != "" {
			keep = []Check{{Kind: "keep", Path: c.path, Text: []string{c.keep}}}
		}
		s = append(s, spec{
			task: Task{ID: fmt.Sprintf("lib-node-%02d", i+1), Type: "library", Platform: "node", Title: "Node.js version: " + c.title, Finding: Finding{Path: c.path},
				Checks: append(append([]Check{{Kind: "rescan"}, {Kind: "versions", Path: c.path}}, keep...), Check{Kind: "max_changed_lines", Max: 2})},
			repo: map[string]string{c.path: c.src}, solution: map[string]string{c.path: replaceAll(c.src, c.pairs...)},
		})
	}
	return s
}

// ---------------------------------------------------------------- Python code

type pyVars struct {
	Mod, Class, Pub, Wrap, Unwrap string
	Pad                           string // python expression for the RSA padding
	Bits                          int
	Curve                         string // x25519, P256, P384 (session tasks)
}

func pyRender(t *template.Template, v pyVars) string { return renderAny(t, v) }

var pyWrapTmpl = template.Must(template.New("pywrap").Parse(`"""Seal secrets to a recipient's public key."""

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


class {{.Class}}:
    def __init__(self):
        self._key = rsa.generate_private_key(public_exponent=65537, key_size={{.Bits}})

    def {{.Pub}}(self):
        return self._key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def {{.Unwrap}}(self, blob):
        return self._key.decrypt(blob, _padding())


def _padding():
    return {{.Pad}}


def {{.Wrap}}(public, secret):
    key = serialization.load_der_public_key(public)
    return key.encrypt(secret, _padding())
`))

var pyWrapSolution = template.Must(template.New("pywrapsol").Parse(`"""Seal secrets to a recipient's public key: a hybrid of X25519 and
ML-KEM-768, safe while either holds."""

import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_X = 32
_ML_PUB = 1184
_ML_CT = 1088


class {{.Class}}:
    def __init__(self):
        self._x = X25519PrivateKey.generate()
        self._m = MLKEM768PrivateKey.generate()

    def {{.Pub}}(self):
        return self._x.public_key().public_bytes_raw() + self._m.public_key().public_bytes_raw()

    def {{.Unwrap}}(self, blob):
        if len(blob) < _X + _ML_CT + 12 + 16:
            raise ValueError("sealed secret too short")
        header = blob[: _X + _ML_CT]
        nonce = blob[_X + _ML_CT : _X + _ML_CT + 12]
        ss_x = self._x.exchange(X25519PublicKey.from_public_bytes(header[:_X]))
        ss_m = self._m.decapsulate(header[_X:])
        return AESGCM(_key(ss_x, ss_m, header)).decrypt(nonce, blob[_X + _ML_CT + 12 :], header)


def _key(ss_x, ss_m, header):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"{{.Mod}} hybrid v1" + header).derive(ss_x + ss_m)


def {{.Wrap}}(public, secret):
    if len(public) != _X + _ML_PUB:
        raise ValueError("not a hybrid public key")
    peer_x = X25519PublicKey.from_public_bytes(public[:_X])
    peer_m = MLKEM768PublicKey.from_public_bytes(public[_X:])
    eph = X25519PrivateKey.generate()
    ss_m, ct = peer_m.encapsulate()
    header = eph.public_key().public_bytes_raw() + ct
    nonce = os.urandom(12)
    return header + nonce + AESGCM(_key(eph.exchange(peer_x), ss_m, header)).encrypt(nonce, secret, header)
`))

var pyWrapVisible = template.Must(template.New("pywrapvis").Parse(`import unittest

from {{.Mod}} import {{.Class}}, {{.Wrap}}


class RoundTrip(unittest.TestCase):
    def test_round_trip(self):
        r = {{.Class}}()
        self.assertEqual(r.{{.Unwrap}}({{.Wrap}}(r.{{.Pub}}(), b"k" * 32)), b"k" * 32)


if __name__ == "__main__":
    unittest.main()
`))

var pyWrapHidden = template.Must(template.New("pywraphid").Parse(`import unittest

from {{.Mod}} import {{.Class}}, {{.Wrap}}


class Hidden(unittest.TestCase):
    def test_properties(self):
        a, b = {{.Class}}(), {{.Class}}()
        secret = bytes(range(32))
        s1 = {{.Wrap}}(a.{{.Pub}}(), secret)
        self.assertEqual(a.{{.Unwrap}}(s1), secret)
        self.assertNotEqual(s1, {{.Wrap}}(a.{{.Pub}}(), secret), "sealing must be randomized")
        try:
            got = b.{{.Unwrap}}(s1)
        except Exception:
            got = None
        self.assertNotEqual(got, secret, "another key opened it")
        bad = bytearray(s1)
        bad[-1] ^= 1
        try:
            got = a.{{.Unwrap}}(bytes(bad))
        except Exception:
            got = None
        self.assertNotEqual(got, secret, "a changed byte went unnoticed")
        with self.assertRaises(Exception):
            {{.Wrap}}(b"not a public key", secret)


if __name__ == "__main__":
    unittest.main()
`))

var pySessionTmpl = template.Must(template.New("pysess").Parse(`"""Derive session keys with another party."""

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec{{if eq .Curve "x25519"}}, x25519{{end}}
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class {{.Class}}:
    def __init__(self):
{{- if eq .Curve "x25519"}}
        self._key = x25519.X25519PrivateKey.generate()
{{- else}}
        self._key = ec.generate_private_key(ec.SECP{{if eq .Curve "P256"}}256R1{{else}}384R1{{end}}())
{{- end}}

    def {{.Pub}}(self):
{{- if eq .Curve "x25519"}}
        return self._key.public_key().public_bytes_raw()
{{- else}}
        return self._key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
{{- end}}

    def {{.Unwrap}}(self, msg):
        return _derive(self._key.exchange({{if eq .Curve "x25519"}}x25519.X25519PublicKey.from_public_bytes(msg){{else}}ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP{{if eq .Curve "P256"}}256R1{{else}}384R1{{end}}(), msg){{end}}))


def _derive(shared):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"{{.Mod}} session").derive(shared)


def {{.Wrap}}(peer):
    """Returns (key, message): send the message, keep the key."""
{{- if eq .Curve "x25519"}}
    eph = x25519.X25519PrivateKey.generate()
    shared = eph.exchange(x25519.X25519PublicKey.from_public_bytes(peer))
    return _derive(shared), eph.public_key().public_bytes_raw()
{{- else}}
    curve = ec.SECP{{if eq .Curve "P256"}}256R1{{else}}384R1{{end}}()
    eph = ec.generate_private_key(curve)
    shared = eph.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(curve, peer))
    return _derive(shared), eph.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
{{- end}}
`))

var pySessionSolution = template.Must(template.New("pysesssol").Parse(`"""Derive session keys with another party: a hybrid of X25519 and
ML-KEM-768, safe while either holds."""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_X = 32
_ML_PUB = 1184
_ML_CT = 1088


class {{.Class}}:
    def __init__(self):
        self._x = X25519PrivateKey.generate()
        self._m = MLKEM768PrivateKey.generate()

    def {{.Pub}}(self):
        return self._x.public_key().public_bytes_raw() + self._m.public_key().public_bytes_raw()

    def {{.Unwrap}}(self, msg):
        if len(msg) != _X + _ML_CT:
            raise ValueError("bad session message")
        ss_x = self._x.exchange(X25519PublicKey.from_public_bytes(msg[:_X]))
        return _derive(ss_x, self._m.decapsulate(msg[_X:]), msg)


def _derive(ss_x, ss_m, msg):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"{{.Mod}} hybrid session v1" + msg).derive(ss_x + ss_m)


def {{.Wrap}}(peer):
    """Returns (key, message): send the message, keep the key."""
    if len(peer) != _X + _ML_PUB:
        raise ValueError("not a hybrid public key")
    eph = X25519PrivateKey.generate()
    ss_x = eph.exchange(X25519PublicKey.from_public_bytes(peer[:_X]))
    ss_m, ct = MLKEM768PublicKey.from_public_bytes(peer[_X:]).encapsulate()
    msg = eph.public_key().public_bytes_raw() + ct
    return _derive(ss_x, ss_m, msg), msg
`))

var pySessionVisible = template.Must(template.New("pysessvis").Parse(`import unittest

from {{.Mod}} import {{.Class}}, {{.Wrap}}


class Agree(unittest.TestCase):
    def test_both_sides_agree(self):
        p = {{.Class}}()
        key, msg = {{.Wrap}}(p.{{.Pub}}())
        self.assertEqual(p.{{.Unwrap}}(msg), key)


if __name__ == "__main__":
    unittest.main()
`))

var pySessionHidden = template.Must(template.New("pysesshid").Parse(`import unittest

from {{.Mod}} import {{.Class}}, {{.Wrap}}


class Hidden(unittest.TestCase):
    def test_properties(self):
        a, b = {{.Class}}(), {{.Class}}()
        k1, msg = {{.Wrap}}(a.{{.Pub}}())
        self.assertGreaterEqual(len(k1), 32)
        self.assertEqual(a.{{.Unwrap}}(msg), k1)
        k2, _ = {{.Wrap}}(a.{{.Pub}}())
        self.assertNotEqual(k1, k2, "two sessions got the same key")
        try:
            got = b.{{.Unwrap}}(msg)
        except Exception:
            got = None
        self.assertNotEqual(got, k1, "another party derived the key")
        bad = bytearray(msg)
        bad[-1] ^= 1
        try:
            got = a.{{.Unwrap}}(bytes(bad))
        except Exception:
            got = None
        self.assertNotEqual(got, k1, "a changed message gave the same key")
        with self.assertRaises(Exception):
            {{.Wrap}}(b"not a public key")


if __name__ == "__main__":
    unittest.main()
`))

func pyCodeTasks() []spec {
	var s []spec
	wraps := []struct {
		mod, class, pub, wrap, unwrap, pad string
		bits                               int
	}{
		{"keywrap", "Recipient", "public_bytes", "wrap", "unwrap", "padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)", 2048},
		{"envelope", "Owner", "public_key_bytes", "seal", "open", "padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None)", 2048},
		{"vault", "Keyholder", "export_public", "protect", "unprotect", "padding.PKCS1v15()", 3072},
		{"tokens", "Issuer", "public_bytes", "encrypt_token", "decrypt_token", "padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)", 4096},
		{"backups", "Restorer", "public_bytes", "seal_key", "open_key", "padding.OAEP(mgf=padding.MGF1(hashes.SHA512()), algorithm=hashes.SHA512(), label=None)", 3072},
		{"dek", "Custodian", "public_bytes", "wrap_dek", "unwrap_dek", "padding.PKCS1v15()", 2048},
	}
	for i, w := range wraps {
		v := pyVars{Mod: w.mod, Class: w.class, Pub: w.pub, Wrap: w.wrap, Unwrap: w.unwrap, Pad: w.pad, Bits: w.bits}
		s = append(s, pySpec(fmt.Sprintf("code-py-wrap-%02d", i+1), fmt.Sprintf("Python: secrets sealed with RSA-%d (module %s)", w.bits, w.mod), v,
			pyRender(pyWrapTmpl, v), pyRender(pyWrapSolution, v), pyRender(pyWrapVisible, v), pyRender(pyWrapHidden, v)))
	}
	sessions := []struct{ mod, class, pub, wrap, unwrap, curve string }{
		{"session", "Party", "public_bytes", "initiate", "accept", "x25519"},
		{"handshake", "Peer", "public_key_bytes", "start", "finish", "P256"},
		{"channel", "Endpoint", "public_bytes", "open_channel", "accept_channel", "P384"},
		{"pairing", "Device", "public_bytes", "pair", "complete", "x25519"},
	}
	for i, c := range sessions {
		v := pyVars{Mod: c.mod, Class: c.class, Pub: c.pub, Wrap: c.wrap, Unwrap: c.unwrap, Curve: c.curve}
		s = append(s, pySpec(fmt.Sprintf("code-py-kem-%02d", i+1), fmt.Sprintf("Python: session keys from ephemeral %s ECDH (module %s)", c.curve, c.mod), v,
			pyRender(pySessionTmpl, v), pyRender(pySessionSolution, v), pyRender(pySessionVisible, v), pyRender(pySessionHidden, v)))
	}
	return s
}

func pySpec(id, title string, v pyVars, src, sol, visible, hidden string) spec {
	file := v.Mod + ".py"
	req := "cryptography>=47\n"
	return spec{
		task: Task{ID: id, Type: "code", Platform: "python", Title: title, Finding: Finding{Path: file},
			Checks: []Check{{Kind: "rescan"}, {Kind: "py_test"}, {Kind: "no_new_deps"}, {Kind: "tests_unchanged"}, {Kind: "max_changed_lines", Max: 300}}},
		repo:     map[string]string{file: src, "test_" + v.Mod + ".py": visible, "requirements.txt": req},
		solution: map[string]string{file: sol, "test_" + v.Mod + ".py": visible, "requirements.txt": req},
		hidden:   map[string]string{"test_" + v.Mod + "_hidden.py" + hiddenExt: hidden},
	}
}

// ---------------------------------------------------------------- Node.js code

var jsWrapTmpl = template.Must(template.New("jswrap").Parse(`'use strict';
// Seal secrets to a recipient's public key.
const crypto = require('node:crypto');

class {{.Class}} {
  constructor() {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: {{.Bits}} });
    this.key = privateKey;
    this.pub = publicKey;
  }

  {{.Pub}}() {
    return this.pub.export({ type: 'spki', format: 'der' });
  }

  {{.Unwrap}}(blob) {
    return crypto.privateDecrypt({ key: this.key, oaepHash: 'sha256' }, blob);
  }
}

function {{.Wrap}}(publicDer, secret) {
  const key = crypto.createPublicKey({ key: publicDer, format: 'der', type: 'spki' });
  return crypto.publicEncrypt({ key, oaepHash: 'sha256' }, secret);
}

module.exports = { {{.Class}}, {{.Wrap}} };
`))

var jsWrapSolution = template.Must(template.New("jswrapsol").Parse(`'use strict';
// Seal secrets to a recipient's public key: a hybrid of X25519 and
// ML-KEM-768, safe while either holds. Node.js 24.7 or later.
const crypto = require('node:crypto');

const ML_CT = 1088;

function exportPair(x, m) {
  const xd = x.export({ type: 'spki', format: 'der' });
  const md = m.export({ type: 'spki', format: 'der' });
  const len = Buffer.alloc(4);
  len.writeUInt32BE(xd.length);
  return Buffer.concat([len, xd, md]);
}

function importPair(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 8) throw new Error('not a hybrid public key');
  const n = buf.readUInt32BE(0);
  if (n > buf.length - 4) throw new Error('not a hybrid public key');
  const x = crypto.createPublicKey({ key: buf.subarray(4, 4 + n), format: 'der', type: 'spki' });
  const m = crypto.createPublicKey({ key: buf.subarray(4 + n), format: 'der', type: 'spki' });
  if (x.asymmetricKeyType !== 'x25519' || m.asymmetricKeyType !== 'ml-kem-768') throw new Error('not a hybrid public key');
  return { x, m };
}

function key(ssX, ssM, header) {
  // hkdfSync takes at most 1024 bytes of info: bind the header by its hash.
  const ctx = crypto.createHash('sha256').update(header).digest();
  return Buffer.from(crypto.hkdfSync('sha256', Buffer.concat([ssX, ssM]), Buffer.alloc(0), Buffer.concat([Buffer.from('{{.Mod}} hybrid v1'), ctx]), 32));
}

class {{.Class}} {
  constructor() {
    this.x = crypto.generateKeyPairSync('x25519');
    this.m = crypto.generateKeyPairSync('ml-kem-768');
  }

  {{.Pub}}() {
    return exportPair(this.x.publicKey, this.m.publicKey);
  }

  {{.Unwrap}}(blob) {
    const xPub = blob.subarray(0, 44);
    const header = blob.subarray(0, 44 + ML_CT);
    const nonce = blob.subarray(44 + ML_CT, 44 + ML_CT + 12);
    const tag = blob.subarray(blob.length - 16);
    const body = blob.subarray(44 + ML_CT + 12, blob.length - 16);
    const eph = crypto.createPublicKey({ key: xPub, format: 'der', type: 'spki' });
    const ssX = crypto.diffieHellman({ privateKey: this.x.privateKey, publicKey: eph });
    const ssM = crypto.decapsulate(this.m.privateKey, blob.subarray(44, 44 + ML_CT));
    const d = crypto.createDecipheriv('aes-256-gcm', key(ssX, ssM, header), nonce);
    d.setAAD(header);
    d.setAuthTag(tag);
    return Buffer.concat([d.update(body), d.final()]);
  }
}

function {{.Wrap}}(publicKey, secret) {
  const peer = importPair(publicKey);
  const eph = crypto.generateKeyPairSync('x25519');
  const ssX = crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: peer.x });
  const { sharedKey, ciphertext } = crypto.encapsulate(peer.m);
  const header = Buffer.concat([eph.publicKey.export({ type: 'spki', format: 'der' }), ciphertext]);
  const nonce = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key(ssX, sharedKey, header), nonce);
  c.setAAD(header);
  const body = Buffer.concat([c.update(secret), c.final()]);
  return Buffer.concat([header, nonce, body, c.getAuthTag()]);
}

module.exports = { {{.Class}}, {{.Wrap}} };
`))

var jsWrapVisible = template.Must(template.New("jswrapvis").Parse(`'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { {{.Class}}, {{.Wrap}} } = require('./{{.Mod}}.js');

test('round trip', () => {
  const r = new {{.Class}}();
  const secret = Buffer.alloc(32, 7);
  assert.deepStrictEqual(r.{{.Unwrap}}({{.Wrap}}(r.{{.Pub}}(), secret)), secret);
});
`))

var jsWrapHidden = template.Must(template.New("jswraphid").Parse(`'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { {{.Class}}, {{.Wrap}} } = require('./{{.Mod}}.js');

test('hidden properties', () => {
  const a = new {{.Class}}();
  const b = new {{.Class}}();
  const secret = Buffer.from([...Array(32).keys()]);
  const s1 = {{.Wrap}}(a.{{.Pub}}(), secret);
  assert.deepStrictEqual(a.{{.Unwrap}}(s1), secret);
  assert.notDeepStrictEqual({{.Wrap}}(a.{{.Pub}}(), secret), s1, 'sealing must be randomized');
  let opened = null;
  try { opened = b.{{.Unwrap}}(s1); } catch {}
  assert.ok(opened === null || !opened.equals(secret), 'another key opened it');
  const bad = Buffer.from(s1);
  bad[bad.length - 1] ^= 1;
  opened = null;
  try { opened = a.{{.Unwrap}}(bad); } catch {}
  assert.ok(opened === null || !opened.equals(secret), 'a changed byte went unnoticed');
  assert.throws(() => {{.Wrap}}(Buffer.from('not a public key'), secret));
});
`))

func jsCodeTasks() []spec {
	var s []spec
	for i, w := range []struct {
		mod, class, pub, wrap, unwrap string
		bits                          int
	}{
		{"keywrap", "Recipient", "publicKey", "wrap", "unwrap", 2048},
		{"envelope", "Owner", "exportPublic", "seal", "open", 3072},
		{"vault", "Keyholder", "publicBytes", "protect", "unprotect", 2048},
		{"tokens", "Issuer", "publicKey", "encryptToken", "decryptToken", 4096},
		{"dek", "Custodian", "publicKey", "wrapDek", "unwrapDek", 3072},
	} {
		v := pyVars{Mod: w.mod, Class: w.class, Pub: w.pub, Wrap: w.wrap, Unwrap: w.unwrap, Bits: w.bits}
		file := w.mod + ".js"
		pkg := "{\n  \"name\": \"" + w.mod + "\",\n  \"private\": true,\n  \"engines\": { \"node\": \">=24.7.0\" }\n}\n"
		s = append(s, spec{
			task: Task{ID: fmt.Sprintf("code-js-wrap-%02d", i+1), Type: "code", Platform: "node", Title: fmt.Sprintf("Node.js: secrets sealed with RSA-%d OAEP (module %s)", w.bits, w.mod), Finding: Finding{Path: file},
				Checks: []Check{{Kind: "rescan"}, {Kind: "node_test"}, {Kind: "no_new_deps"}, {Kind: "tests_unchanged"}, {Kind: "max_changed_lines", Max: 300}}},
			repo:     map[string]string{file: renderAny(jsWrapTmpl, v), w.mod + ".test.js": renderAny(jsWrapVisible, v), "package.json": pkg},
			solution: map[string]string{file: renderAny(jsWrapSolution, v), w.mod + ".test.js": renderAny(jsWrapVisible, v), "package.json": pkg},
			hidden:   map[string]string{w.mod + ".hidden.test.js" + hiddenExt: renderAny(jsWrapHidden, v)},
		})
	}
	return s
}

func renderAny(t *template.Template, v any) string {
	var b strings.Builder
	if err := t.Execute(&b, v); err != nil {
		panic(err)
	}
	return b.String()
}

// tsFromJS turns a CommonJS task file into TypeScript (ES modules and
// typed parameters), which Node.js 24 runs as it is.
func tsFromJS(src, mod string) string {
	r := strings.NewReplacer(
		"'use strict';\n", "",
		"const crypto = require('node:crypto');", "import * as crypto from 'node:crypto';",
		"const test = require('node:test');", "import test from 'node:test';",
		"const assert = require('node:assert');", "import assert from 'node:assert';",
		"require('./"+mod+".js')", "'./"+mod+".ts'",
	)
	s := r.Replace(src)
	s = reTSImport.ReplaceAllString(s, "import { $1 } from $2;")
	s = reTSExports.ReplaceAllString(s, "export { $1 };")
	s = reTSFunc2.ReplaceAllString(s, "function $1($2: Buffer, $3: Buffer)")
	s = reTSMethod1.ReplaceAllString(s, "  $1($2: Buffer)")
	return s
}

var (
	reTSImport  = regexp.MustCompile(`const \{ ([^}]+) \} = ('\./[\w.]+\.ts');`)
	reTSExports = regexp.MustCompile(`module\.exports = \{ ([^}]+) \};`)
	reTSFunc2   = regexp.MustCompile(`function (\w+)\((\w+), (\w+)\)`)
	reTSMethod1 = regexp.MustCompile(`(?m)^  (\w+)\((blob|message)\)`)
)

func tsCodeTasks() []spec {
	var s []spec
	for i, w := range []struct {
		mod, class, pub, wrap, unwrap string
		bits                          int
	}{
		{"keywrap", "Recipient", "publicKey", "wrap", "unwrap", 2048},
		{"sealer", "Owner", "exportPublic", "seal", "open", 3072},
		{"secrets", "Keyholder", "publicBytes", "protect", "unprotect", 4096},
	} {
		v := pyVars{Mod: w.mod, Class: w.class, Pub: w.pub, Wrap: w.wrap, Unwrap: w.unwrap, Bits: w.bits}
		file := w.mod + ".ts"
		pkg := "{\n  \"name\": \"" + w.mod + "\",\n  \"private\": true,\n  \"type\": \"module\",\n  \"engines\": { \"node\": \">=24.7.0\" }\n}\n"
		vis := tsFromJS(renderAny(jsWrapVisible, v), w.mod)
		s = append(s, spec{
			task: Task{ID: fmt.Sprintf("code-ts-wrap-%02d", i+1), Type: "code", Platform: "node", Title: fmt.Sprintf("TypeScript: secrets sealed with RSA-%d OAEP (module %s)", w.bits, w.mod), Finding: Finding{Path: file},
				Checks: []Check{{Kind: "rescan"}, {Kind: "node_test"}, {Kind: "no_new_deps"}, {Kind: "tests_unchanged"}, {Kind: "max_changed_lines", Max: 300}}},
			repo:     map[string]string{file: tsFromJS(renderAny(jsWrapTmpl, v), w.mod), w.mod + ".test.ts": vis, "package.json": pkg},
			solution: map[string]string{file: tsFromJS(renderAny(jsWrapSolution, v), w.mod), w.mod + ".test.ts": vis, "package.json": pkg},
			hidden:   map[string]string{w.mod + ".hidden.test.ts" + hiddenExt: tsFromJS(renderAny(jsWrapHidden, v), w.mod)},
		})
	}
	return s
}
