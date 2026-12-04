// Local keyring, file-compatible with the Go CLI (~/.rewrap/keyring.json). Node only.
import { readFileSync, writeFileSync, renameSync, existsSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { homedir } from 'node:os';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { concat, lookup } from './kem.js';
import { KEMIdentity, KEMRecipient, RWPError } from './rwp.js';

export interface Key { kid: string; scheme: string; publicKey: Uint8Array; privateKey?: Uint8Array; label?: string; created: string; status: string }

export function kidFor(scheme: string, pub: Uint8Array): string {
  return 'rk_' + bytesToHex(sha256(concat(new TextEncoder().encode(scheme), new Uint8Array([0]), pub))).slice(0, 16);
}

export function defaultPath(): string { return process.env.REWRAP_KEYRING || join(homedir(), '.rewrap', 'keyring.json'); }

const b64 = (b: Uint8Array) => Buffer.from(b).toString('base64');
const unb64 = (s?: string) => (s ? new Uint8Array(Buffer.from(s, 'base64')) : undefined);

export class Keyring {
  constructor(readonly path: string = defaultPath(), public keys: Key[] = []) {}

  static open(path: string = defaultPath()): Keyring {
    if (!existsSync(path)) return new Keyring(path);
    const d = JSON.parse(readFileSync(path, 'utf8'));
    const keys: Key[] = (d.keys ?? []).map((k: any) => ({
      kid: k.kid, scheme: k.scheme, publicKey: unb64(k.public)!, privateKey: unb64(k.private),
      label: k.label, created: k.created ?? '', status: k.status ?? 'active',
    }));
    for (const k of keys) {
      if (kidFor(k.scheme, k.publicKey) !== k.kid) throw new RWPError(`keyring: key ${k.kid}: KID does not match`);
      if (k.privateKey && Buffer.compare(Buffer.from(lookup(k.scheme).publicKey(k.privateKey)), Buffer.from(k.publicKey)) !== 0)
        throw new RWPError(`keyring: key ${k.kid}: private key does not match`);
    }
    return new Keyring(path, keys);
  }

  save(): void {
    mkdirSync(dirname(this.path), { recursive: true, mode: 0o700 });
    const keys = this.keys.map(k => {
      const o: Record<string, string> = { kid: k.kid, scheme: k.scheme };
      if (k.label) o.label = k.label;
      o.public = b64(k.publicKey);
      if (k.privateKey) o.private = b64(k.privateKey);
      o.created = k.created; o.status = k.status;
      return o;
    });
    const tmp = this.path + '.tmp';
    writeFileSync(tmp, JSON.stringify({ version: 1, keys }, null, 2), { mode: 0o600 });
    renameSync(tmp, this.path);
  }

  generate(scheme = 'X25519MLKEM768', label = ''): Key {
    const { publicKey, privateKey } = lookup(scheme).generateKey();
    const k: Key = { kid: kidFor(scheme, publicKey), scheme, publicKey, privateKey, label, created: new Date().toISOString().replace(/\.\d+Z$/, 'Z'), status: 'active' };
    this.keys.push(k);
    return k;
  }

  get(kid: string): Key {
    const k = this.keys.find(x => x.kid === kid);
    if (!k) throw new RWPError(`keyring: unknown key ${kid}`);
    return k;
  }

  active(scheme: string): Key {
    for (let i = this.keys.length - 1; i >= 0; i--) {
      const k = this.keys[i];
      if (k.scheme === scheme && k.status === 'active' && k.privateKey) return k;
    }
    throw new RWPError(`keyring: no active ${scheme} key (run \`rewrap keygen\`)`);
  }

  recipient(kid: string): KEMRecipient { const k = this.get(kid); return new KEMRecipient(lookup(k.scheme), k.kid, k.publicKey); }

  identities(): KEMIdentity[] {
    return this.keys.filter(k => k.privateKey).map(k => new KEMIdentity(lookup(k.scheme), k.kid, k.privateKey!));
  }
}
