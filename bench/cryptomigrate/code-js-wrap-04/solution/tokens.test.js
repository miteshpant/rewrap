'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { Issuer, encryptToken } = require('./tokens.js');

test('round trip', () => {
  const r = new Issuer();
  const secret = Buffer.alloc(32, 7);
  assert.deepStrictEqual(r.decryptToken(encryptToken(r.publicKey(), secret)), secret);
});
