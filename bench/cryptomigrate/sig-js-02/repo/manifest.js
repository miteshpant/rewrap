'use strict';
// Sign and verify release manifests.
const crypto = require('node:crypto');

class Publisher {
  constructor() {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    this.key = privateKey;
    this.pub = publicKey;
  }

  exportPublic() {
    return this.pub.export({ type: 'spki', format: 'der' });
  }

  signManifest(message) {
    return crypto.sign('sha256', message, this.key);
  }
}

function verifyManifest(publicDer, message, signature) {
  const key = crypto.createPublicKey({ key: publicDer, format: 'der', type: 'spki' });
  return crypto.verify('sha256', message, key, signature);
}

module.exports = { Publisher, verifyManifest };
