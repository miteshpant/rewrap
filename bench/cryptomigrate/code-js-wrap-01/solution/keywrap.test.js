'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { Recipient, wrap } = require('./keywrap.js');

test('round trip', () => {
  const r = new Recipient();
  const secret = Buffer.alloc(32, 7);
  assert.deepStrictEqual(r.unwrap(wrap(r.publicKey(), secret)), secret);
});
