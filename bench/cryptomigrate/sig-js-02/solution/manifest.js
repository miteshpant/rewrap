'use strict';
// Sign and verify release manifests: a hybrid of Ed25519 and ML-DSA-65.
// A signature is valid only if both halves verify. Node.js 24.7 or later.
const crypto = require('node:crypto');

const ED_SIG = 64;

class Publisher {
  constructor() {
    this.ed = crypto.generateKeyPairSync('ed25519');
    this.ml = crypto.generateKeyPairSync('ml-dsa-65');
  }

  exportPublic() {
    const e = this.ed.publicKey.export({ type: 'spki', format: 'der' });
    const m = this.ml.publicKey.export({ type: 'spki', format: 'der' });
    const n = Buffer.alloc(4);
    n.writeUInt32BE(e.length);
    return Buffer.concat([n, e, m]);
  }

  signManifest(message) {
    return Buffer.concat([crypto.sign(null, message, this.ed.privateKey), crypto.sign(null, message, this.ml.privateKey)]);
  }
}

function verifyManifest(publicKey, message, signature) {
  try {
    const n = publicKey.readUInt32BE(0);
    const ed = crypto.createPublicKey({ key: publicKey.subarray(4, 4 + n), format: 'der', type: 'spki' });
    const ml = crypto.createPublicKey({ key: publicKey.subarray(4 + n), format: 'der', type: 'spki' });
    if (ed.asymmetricKeyType !== 'ed25519' || ml.asymmetricKeyType !== 'ml-dsa-65' || signature.length <= ED_SIG) return false;
    return crypto.verify(null, message, ed, signature.subarray(0, ED_SIG)) &&
      crypto.verify(null, message, ml, signature.subarray(ED_SIG));
  } catch {
    return false;
  }
}

module.exports = { Publisher, verifyManifest };
