'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { Signer, verify } = require('./release.js');

test('sign and verify', () => {
  const s = new Signer();
  const m = Buffer.from('release 1.0');
  assert.ok(verify(s.publicKey(), m, s.sign(m)));
  assert.ok(!verify(s.publicKey(), Buffer.from('release 1.1'), s.sign(m)));
});
