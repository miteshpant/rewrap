// Seal secrets to a recipient's public key.
import * as crypto from 'node:crypto';

class Keyholder {
  constructor() {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 4096 });
    this.key = privateKey;
    this.pub = publicKey;
  }

  publicBytes() {
    return this.pub.export({ type: 'spki', format: 'der' });
  }

  unprotect(blob: Buffer) {
    return crypto.privateDecrypt({ key: this.key, oaepHash: 'sha256' }, blob);
  }
}

function protect(publicDer: Buffer, secret: Buffer) {
  const key = crypto.createPublicKey({ key: publicDer, format: 'der', type: 'spki' });
  return crypto.publicEncrypt({ key, oaepHash: 'sha256' }, secret);
}

export { Keyholder, protect };
