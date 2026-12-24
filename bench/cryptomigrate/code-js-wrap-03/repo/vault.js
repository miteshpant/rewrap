'use strict';
// Seal secrets to a recipient's public key.
const crypto = require('node:crypto');

class Keyholder {
  constructor() {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    this.key = privateKey;
    this.pub = publicKey;
  }

  publicBytes() {
    return this.pub.export({ type: 'spki', format: 'der' });
  }

  unprotect(blob) {
    return crypto.privateDecrypt({ key: this.key, oaepHash: 'sha256' }, blob);
  }
}

function protect(publicDer, secret) {
  const key = crypto.createPublicKey({ key: publicDer, format: 'der', type: 'spki' });
  return crypto.publicEncrypt({ key, oaepHash: 'sha256' }, secret);
}

module.exports = { Keyholder, protect };
