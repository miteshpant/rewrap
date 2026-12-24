import test from 'node:test';
import assert from 'node:assert';
import { Owner, seal } from './sealer.ts';

test('round trip', () => {
  const r = new Owner();
  const secret = Buffer.alloc(32, 7);
  assert.deepStrictEqual(r.open(seal(r.exportPublic(), secret)), secret);
});
