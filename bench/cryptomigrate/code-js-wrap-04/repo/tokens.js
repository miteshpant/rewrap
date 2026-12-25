'use strict';
// Seal secrets to a recipient's public key.
const crypto = require('node:crypto');

class Issuer {
  constructor() {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 4096 });
    this.key = privateKey;
    this.pub = publicKey;
  }

  publicKey() {
    return this.pub.export({ type: 'spki', format: 'der' });
  }

  decryptToken(blob) {
    return crypto.privateDecrypt({ key: this.key, oaepHash: 'sha256' }, blob);
  }
}

function encryptToken(publicDer, secret) {
  const key = crypto.createPublicKey({ key: publicDer, format: 'der', type: 'spki' });
  return crypto.publicEncrypt({ key, oaepHash: 'sha256' }, secret);
}

module.exports = { Issuer, encryptToken };
