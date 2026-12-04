import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, mkdtempSync, statSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';

import {
  encrypt, decrypt, rewrap, readHeader, headerLength, isRWP, compliant,
  KEMRecipient, KEMIdentity, hybrid, x25519, lookup, Client, RWPError, NoIdentityError,
} from '../dist/index.js';
import { Keyring, kidFor } from '../dist/keyring.js';

const here = dirname(fileURLToPath(import.meta.url));
const vectors = JSON.parse(readFileSync(join(here, '..', '..', '..', 'spec', 'vectors', 'rwp-v1.json'), 'utf8'));
const b64 = (s?: string) => (s ? new Uint8Array(Buffer.from(s, 'base64')) : new Uint8Array());
const ids = () => vectors.keys.map((k: any) => new KEMIdentity(lookup(k.scheme), k.kid, b64(k.private)));
const utf8 = (s: string) => new TextEncoder().encode(s);

for (const c of vectors.valid) {
  test(`vector: ${c.name}`, () => {
    const { header, plaintext } = decrypt(b64(c.ciphertext), ids());
    assert.deepEqual(plaintext, b64(c.plaintext));
    assert.equal(header.policy, c.policy);
    assert.deepEqual(header.meta, c.meta ?? {});
  });
}
for (const c of vectors.invalid) {
  test(`vector rejected: ${c.name}`, () => {
    assert.throws(() => decrypt(b64(c.ciphertext), ids()), RWPError);
  });
}

function pair(scheme = hybrid, kid = 'k') {
  const { publicKey, privateKey } = scheme.generateKey();
  return [new KEMRecipient(scheme, kid, publicKey), new KEMIdentity(scheme, kid, privateKey)] as const;
}

test('round trip at chunk boundaries', () => {
  const [r, i] = pair();
  for (const n of [0, 1, 63, 64, 65, 200, 70_000]) {
    const pt = new Uint8Array(randomBytes(n));
    const ct = encrypt(pt, [r], { policy: 'pq-hybrid', chunkSize: 64 });
    assert.deepEqual(decrypt(ct, [i]).plaintext, pt, `n=${n}`);
  }
});

test('kem sizes and determinism', () => {
  for (const s of [hybrid, x25519]) {
    const { publicKey, privateKey } = s.generateKey();
    assert.equal(publicKey.length, s.publicKeySize);
    assert.deepEqual(s.publicKey(privateKey), publicKey);
    const { sharedSecret, enc } = s.encapsulate(publicKey);
    assert.equal(enc.length, s.encapsulationSize);
    assert.deepEqual(s.decapsulate(privateKey, enc), sharedSecret);
  }
});

test('wrong key', () => {
  const [r] = pair();
  const [, stranger] = pair();
  assert.throws(() => decrypt(encrypt(utf8('x'), [r], { policy: 'p' }), [stranger]), NoIdentityError);
});

test('rewrap keeps the payload', () => {
  const [oldR, oldI] = pair(x25519, 'legacy');
  const [newR, newI] = pair(hybrid, 'pq');
  const pt = new Uint8Array(randomBytes(5000));
  const ct = encrypt(pt, [oldR], { policy: 'legacy-x25519', chunkSize: 256 });
  const re = rewrap(ct, [oldI], [newR], { policy: 'pq-hybrid' });
  assert.deepEqual(ct.slice(headerLength(ct)), re.slice(headerLength(re)));
  const out = decrypt(re, [newI]);
  assert.deepEqual(out.plaintext, pt);
  assert.equal(out.header.policy, 'pq-hybrid');
  assert.throws(() => decrypt(re, [oldI]), NoIdentityError);
});

test('header inspection and compliance', () => {
  const [r] = pair(x25519, 'rk_old');
  const ct = encrypt(utf8('x'), [r], { policy: 'legacy-x25519', meta: { a: 'b' } });
  const h = readHeader(ct);
  assert.equal(h.recipients[0].type, 'X25519');
  assert.equal(h.recipients[0].kid, 'rk_old');
  assert.deepEqual(h.meta, { a: 'b' });
  const [ok, reason] = compliant(h, 'pq-hybrid');
  assert.equal(ok, false);
  assert.ok(reason);
  assert.ok(isRWP(ct) && !isRWP(utf8('PK')));
});

test('Go-compatible keyring and client', () => {
  const dir = mkdtempSync(join(tmpdir(), 'rewrap-'));
  const kr = new Keyring(join(dir, 'keyring.json'));
  const k = kr.generate('X25519MLKEM768', 'ts');
  kr.save();
  assert.equal(statSync(join(dir, 'keyring.json')).mode & 0o777, 0o600);
  const kr2 = Keyring.open(join(dir, 'keyring.json'));
  assert.equal(kr2.get(k.kid).kid, kidFor('X25519MLKEM768', k.publicKey));
  const c = new Client(kr2);
  const ct = c.encrypt(utf8('by policy'), 'pq-hybrid-25y');
  assert.deepEqual(c.decrypt(ct), utf8('by policy'));
  assert.equal(c.compliant(ct, 'pq-hybrid-25y')[0], true);
  assert.throws(() => c.encrypt(utf8('x'), 'nope'), RWPError);
});

const bin = process.env.REWRAP_BIN;
test('interop with the Go CLI', { skip: !bin && 'set REWRAP_BIN' }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'rewrap-'));
  const keyring = join(dir, 'keyring.json');
  execFileSync(bin!, ['keygen', '--keyring', keyring]);
  const c = new Client(Keyring.open(keyring));
  const fromTs = c.encrypt(utf8('from typescript'), 'pq-hybrid');
  assert.equal(execFileSync(bin!, ['decrypt', '--keyring', keyring], { input: fromTs }).toString(), 'from typescript');
  const fromGo = execFileSync(bin!, ['encrypt', '--keyring', keyring, '-p', 'pq-hybrid-25y'], { input: 'from go' });
  assert.equal(new TextDecoder().decode(c.decrypt(new Uint8Array(fromGo))), 'from go');
});
