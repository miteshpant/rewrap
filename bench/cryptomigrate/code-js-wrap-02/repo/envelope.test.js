'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { Owner, seal } = require('./envelope.js');

test('round trip', () => {
  const r = new Owner();
  const secret = Buffer.alloc(32, 7);
  assert.deepStrictEqual(r.open(seal(r.exportPublic(), secret)), secret);
});
