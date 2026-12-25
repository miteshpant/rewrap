'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { Publisher, verifyManifest } = require('./manifest.js');

test('sign and verify', () => {
  const s = new Publisher();
  const m = Buffer.from('release 1.0');
  assert.ok(verifyManifest(s.exportPublic(), m, s.signManifest(m)));
  assert.ok(!verifyManifest(s.exportPublic(), Buffer.from('release 1.1'), s.signManifest(m)));
});
