// Seal secrets to a recipient's public key: a hybrid of X25519 and
// ML-KEM-768, safe while either holds. Node.js 24.7 or later.
import * as crypto from 'node:crypto';

const ML_CT = 1088;

function exportPair(x: Buffer, m: Buffer) {
  const xd = x.export({ type: 'spki', format: 'der' });
  const md = m.export({ type: 'spki', format: 'der' });
  const len = Buffer.alloc(4);
  len.writeUInt32BE(xd.length);
  return Buffer.concat([len, xd, md]);
}

function importPair(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 8) throw new Error('not a hybrid public key');
  const n = buf.readUInt32BE(0);
  if (n > buf.length - 4) throw new Error('not a hybrid public key');
  const x = crypto.createPublicKey({ key: buf.subarray(4, 4 + n), format: 'der', type: 'spki' });
  const m = crypto.createPublicKey({ key: buf.subarray(4 + n), format: 'der', type: 'spki' });
  if (x.asymmetricKeyType !== 'x25519' || m.asymmetricKeyType !== 'ml-kem-768') throw new Error('not a hybrid public key');
  return { x, m };
}

function key(ssX, ssM, header) {
  // hkdfSync takes at most 1024 bytes of info: bind the header by its hash.
  const ctx = crypto.createHash('sha256').update(header).digest();
  return Buffer.from(crypto.hkdfSync('sha256', Buffer.concat([ssX, ssM]), Buffer.alloc(0), Buffer.concat([Buffer.from('secrets hybrid v1'), ctx]), 32));
}

class Keyholder {
  constructor() {
    this.x = crypto.generateKeyPairSync('x25519');
    this.m = crypto.generateKeyPairSync('ml-kem-768');
  }

  publicBytes() {
    return exportPair(this.x.publicKey, this.m.publicKey);
  }

  unprotect(blob: Buffer) {
    const xPub = blob.subarray(0, 44);
    const header = blob.subarray(0, 44 + ML_CT);
    const nonce = blob.subarray(44 + ML_CT, 44 + ML_CT + 12);
    const tag = blob.subarray(blob.length - 16);
    const body = blob.subarray(44 + ML_CT + 12, blob.length - 16);
    const eph = crypto.createPublicKey({ key: xPub, format: 'der', type: 'spki' });
    const ssX = crypto.diffieHellman({ privateKey: this.x.privateKey, publicKey: eph });
    const ssM = crypto.decapsulate(this.m.privateKey, blob.subarray(44, 44 + ML_CT));
    const d = crypto.createDecipheriv('aes-256-gcm', key(ssX, ssM, header), nonce);
    d.setAAD(header);
    d.setAuthTag(tag);
    return Buffer.concat([d.update(body), d.final()]);
  }
}

function protect(publicKey: Buffer, secret: Buffer) {
  const peer = importPair(publicKey);
  const eph = crypto.generateKeyPairSync('x25519');
  const ssX = crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: peer.x });
  const { sharedKey, ciphertext } = crypto.encapsulate(peer.m);
  const header = Buffer.concat([eph.publicKey.export({ type: 'spki', format: 'der' }), ciphertext]);
  const nonce = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key(ssX, sharedKey, header), nonce);
  c.setAAD(header);
  const body = Buffer.concat([c.update(secret), c.final()]);
  return Buffer.concat([header, nonce, body, c.getAuthTag()]);
}

export { Keyholder, protect };
