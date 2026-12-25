'use strict';
// Sign and verify release manifests.
const crypto = require('node:crypto');

class Notary {
  constructor() {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-384' });
    this.key = privateKey;
    this.pub = publicKey;
  }

  publicKey() {
    return this.pub.export({ type: 'spki', format: 'der' });
  }

  attest(message) {
    return crypto.sign('sha256', message, this.key);
  }
}

function check(publicDer, message, signature) {
  const key = crypto.createPublicKey({ key: publicDer, format: 'der', type: 'spki' });
  return crypto.verify('sha256', message, key, signature);
}

module.exports = { Notary, check };
