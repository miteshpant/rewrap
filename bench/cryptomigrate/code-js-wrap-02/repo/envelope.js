'use strict';
// Seal secrets to a recipient's public key.
const crypto = require('node:crypto');

class Owner {
  constructor() {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
    this.key = privateKey;
    this.pub = publicKey;
  }

  exportPublic() {
    return this.pub.export({ type: 'spki', format: 'der' });
  }

  open(blob) {
    return crypto.privateDecrypt({ key: this.key, oaepHash: 'sha256' }, blob);
  }
}

function seal(publicDer, secret) {
  const key = crypto.createPublicKey({ key: publicDer, format: 'der', type: 'spki' });
  return crypto.publicEncrypt({ key, oaepHash: 'sha256' }, secret);
}

module.exports = { Owner, seal };
