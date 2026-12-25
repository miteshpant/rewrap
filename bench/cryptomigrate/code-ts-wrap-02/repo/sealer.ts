// Seal secrets to a recipient's public key.
import * as crypto from 'node:crypto';

class Owner {
  constructor() {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
    this.key = privateKey;
    this.pub = publicKey;
  }

  exportPublic() {
    return this.pub.export({ type: 'spki', format: 'der' });
  }

  open(blob: Buffer) {
    return crypto.privateDecrypt({ key: this.key, oaepHash: 'sha256' }, blob);
  }
}

function seal(publicDer: Buffer, secret: Buffer) {
  const key = crypto.createPublicKey({ key: publicDer, format: 'der', type: 'spki' });
  return crypto.publicEncrypt({ key, oaepHash: 'sha256' }, secret);
}

export { Owner, seal };
