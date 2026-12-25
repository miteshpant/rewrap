// Seal secrets to a recipient's public key.
import * as crypto from 'node:crypto';

class Recipient {
  constructor() {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    this.key = privateKey;
    this.pub = publicKey;
  }

  publicKey() {
    return this.pub.export({ type: 'spki', format: 'der' });
  }

  unwrap(blob: Buffer) {
    return crypto.privateDecrypt({ key: this.key, oaepHash: 'sha256' }, blob);
  }
}

function wrap(publicDer: Buffer, secret: Buffer) {
  const key = crypto.createPublicKey({ key: publicDer, format: 'der', type: 'spki' });
  return crypto.publicEncrypt({ key, oaepHash: 'sha256' }, secret);
}

export { Recipient, wrap };
