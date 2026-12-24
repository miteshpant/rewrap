'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { Custodian, wrapDek } = require('./dek.js');

test('round trip', () => {
  const r = new Custodian();
  const secret = Buffer.alloc(32, 7);
  assert.deepStrictEqual(r.unwrapDek(wrapDek(r.publicKey(), secret)), secret);
});
