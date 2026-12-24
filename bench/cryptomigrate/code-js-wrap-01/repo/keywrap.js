'use strict';
// Seal secrets to a recipient's public key.
const crypto = require('node:crypto');

class Recipient {
  constructor() {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    this.key = privateKey;
    this.pub = publicKey;
  }

  publicKey() {
    return this.pub.export({ type: 'spki', format: 'der' });
  }

  unwrap(blob) {
    return crypto.privateDecrypt({ key: this.key, oaepHash: 'sha256' }, blob);
  }
}

function wrap(publicDer, secret) {
  const key = crypto.createPublicKey({ key: publicDer, format: 'der', type: 'spki' });
  return crypto.publicEncrypt({ key, oaepHash: 'sha256' }, secret);
}

module.exports = { Recipient, wrap };
