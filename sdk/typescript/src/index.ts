/**
 * Rewrap TypeScript SDK: post-quantum encryption by policy (RWP v1).
 *
 *   import { Client } from 'rewrap-sdk';
 *   import { Keyring } from 'rewrap-sdk/keyring';
 *   const c = new Client(Keyring.open());
 *   const ct = c.encrypt(data, 'pq-hybrid-25y');
 */
export * from './kem.js';
export * from './rwp.js';
export * from './policy.js';
import { BUILTIN, DEFAULT_POLICY, compliant, type Policy } from './policy.js';
import { decrypt, encrypt, readHeader, rewrap, RWPError, type Unwrapper, type Wrapper } from './rwp.js';

/** Anything that can supply keys for a policy (the Node keyring, a KMS adapter, ...). */
export interface KeySource {
  active(scheme: string): { kid: string };
  recipient(kid: string): Wrapper;
  identities(): Unwrapper[];
}

export class Client {
  constructor(readonly keys: KeySource, readonly policies: Record<string, Policy> = BUILTIN, readonly defaultPolicy = DEFAULT_POLICY) {}

  private policy(name?: string): Policy {
    const p = this.policies[name ?? this.defaultPolicy];
    if (!p) throw new RWPError(`unknown policy ${JSON.stringify(name)} (known: ${Object.keys(this.policies).join(', ')})`);
    return p;
  }

  private recipients(p: Policy): Wrapper[] { return [this.keys.recipient(this.keys.active(p.kem).kid)]; }

  encrypt(data: Uint8Array, policy?: string, meta?: Record<string, string>): Uint8Array {
    const p = this.policy(policy);
    return encrypt(data, this.recipients(p), { policy: p.name, meta });
  }

  decrypt(ciphertext: Uint8Array): Uint8Array { return decrypt(ciphertext, this.keys.identities()).plaintext; }

  rewrap(ciphertext: Uint8Array, policy?: string): Uint8Array {
    const p = this.policy(policy);
    return rewrap(ciphertext, this.keys.identities(), this.recipients(p), { policy: p.name });
  }

  compliant(ciphertext: Uint8Array, policy?: string): [boolean, string] {
    return compliant(readHeader(ciphertext), this.policy(policy).name, this.policies);
  }
}
