'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { Notary, check } = require('./audit.js');

test('sign and verify', () => {
  const s = new Notary();
  const m = Buffer.from('release 1.0');
  assert.ok(check(s.publicKey(), m, s.attest(m)));
  assert.ok(!check(s.publicKey(), Buffer.from('release 1.1'), s.attest(m)));
});
