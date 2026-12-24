'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { Keyholder, protect } = require('./vault.js');

test('round trip', () => {
  const r = new Keyholder();
  const secret = Buffer.alloc(32, 7);
  assert.deepStrictEqual(r.unprotect(protect(r.publicBytes(), secret)), secret);
});
