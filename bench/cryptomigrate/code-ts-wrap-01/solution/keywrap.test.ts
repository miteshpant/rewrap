import test from 'node:test';
import assert from 'node:assert';
import { Recipient, wrap } from './keywrap.ts';

test('round trip', () => {
  const r = new Recipient();
  const secret = Buffer.alloc(32, 7);
  assert.deepStrictEqual(r.unwrap(wrap(r.publicKey(), secret)), secret);
});
