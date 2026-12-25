import test from 'node:test';
import assert from 'node:assert';
import { Keyholder, protect } from './secrets.ts';

test('round trip', () => {
  const r = new Keyholder();
  const secret = Buffer.alloc(32, 7);
  assert.deepStrictEqual(r.unprotect(protect(r.publicBytes(), secret)), secret);
});
