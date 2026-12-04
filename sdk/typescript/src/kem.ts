// Key encapsulation schemes for RWP v1. Primitives come from @noble.
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { x25519 as X } from '@noble/curves/ed25519.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { randomBytes } from '@noble/hashes/utils.js';

export interface Scheme {
  readonly name: string;
  readonly postQuantum: boolean;
  readonly publicKeySize: number;
  readonly privateKeySize: number;
  readonly encapsulationSize: number;
  generateKey(): { publicKey: Uint8Array; privateKey: Uint8Array };
  publicKey(priv: Uint8Array): Uint8Array;
  encapsulate(pub: Uint8Array): { sharedSecret: Uint8Array; enc: Uint8Array };
  decapsulate(priv: Uint8Array, enc: Uint8Array): Uint8Array;
}

const enc = new TextEncoder();

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

function combine(label: string, ...parts: Uint8Array[]): Uint8Array {
  return sha3_256(concat(enc.encode(label), ...parts));
}

function checkLen(b: Uint8Array, n: number, what: string) {
  if (b.length !== n) throw new Error(`kem: wrong ${what} size`);
}

export const hybrid: Scheme = {
  name: 'X25519MLKEM768',
  postQuantum: true,
  publicKeySize: 32 + 1184,
  privateKeySize: 32 + 64,
  encapsulationSize: 32 + 1088,
  generateKey() {
    const xs = X.utils.randomSecretKey();
    const seed = randomBytes(64);
    return { publicKey: concat(X.getPublicKey(xs), ml_kem768.keygen(seed).publicKey), privateKey: concat(xs, seed) };
  },
  publicKey(priv) {
    checkLen(priv, 96, 'private key');
    return concat(X.getPublicKey(priv.subarray(0, 32)), ml_kem768.keygen(priv.subarray(32)).publicKey);
  },
  encapsulate(pub) {
    checkLen(pub, this.publicKeySize, 'public key');
    const eph = X.utils.randomSecretKey();
    const ssX = X.getSharedSecret(eph, pub.subarray(0, 32));
    const { cipherText, sharedSecret: ssM } = ml_kem768.encapsulate(pub.subarray(32));
    const ephPub = X.getPublicKey(eph);
    return { sharedSecret: combine('rewrap/v1/kem/X25519MLKEM768', ssM, ssX, ephPub, pub.subarray(0, 32)), enc: concat(ephPub, cipherText) };
  },
  decapsulate(priv, e) {
    checkLen(priv, 96, 'private key');
    checkLen(e, this.encapsulationSize, 'encapsulation');
    const xs = priv.subarray(0, 32);
    const ssX = X.getSharedSecret(xs, e.subarray(0, 32));
    const ssM = ml_kem768.decapsulate(e.subarray(32), ml_kem768.keygen(priv.subarray(32)).secretKey);
    return combine('rewrap/v1/kem/X25519MLKEM768', ssM, ssX, e.subarray(0, 32), X.getPublicKey(xs));
  },
};

export const x25519: Scheme = {
  name: 'X25519',
  postQuantum: false,
  publicKeySize: 32,
  privateKeySize: 32,
  encapsulationSize: 32,
  generateKey() {
    const s = X.utils.randomSecretKey();
    return { publicKey: X.getPublicKey(s), privateKey: s };
  },
  publicKey(priv) { return X.getPublicKey(priv); },
  encapsulate(pub) {
    checkLen(pub, 32, 'public key');
    const eph = X.utils.randomSecretKey();
    const ephPub = X.getPublicKey(eph);
    return { sharedSecret: combine('rewrap/v1/kem/X25519', X.getSharedSecret(eph, pub), ephPub, pub), enc: ephPub };
  },
  decapsulate(priv, e) {
    checkLen(e, 32, 'encapsulation');
    return combine('rewrap/v1/kem/X25519', X.getSharedSecret(priv, e), e, X.getPublicKey(priv));
  },
};

export function lookup(name: string): Scheme {
  if (name === hybrid.name) return hybrid;
  if (name === x25519.name) return x25519;
  throw new Error(`kem: unknown scheme ${JSON.stringify(name)}`);
}
