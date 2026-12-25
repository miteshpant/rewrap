'use strict';
// Sign and verify release manifests.
const crypto = require('node:crypto');

class Signer {
  constructor() {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    this.key = privateKey;
    this.pub = publicKey;
  }

  publicKey() {
    return this.pub.export({ type: 'spki', format: 'der' });
  }

  sign(message) {
    return crypto.sign(null, message, this.key);
  }
}

function verify(publicDer, message, signature) {
  const key = crypto.createPublicKey({ key: publicDer, format: 'der', type: 'spki' });
  return crypto.verify(null, message, key, signature);
}

module.exports = { Signer, verify };
