// The RWP v1 ciphertext format (spec/RWP-v1.md).
import { gcm } from '@noble/ciphers/aes.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { concat, type Scheme } from './kem.js';

export const MAGIC = new Uint8Array([0x52, 0x57, 0x50, 0x01]);
export const AEAD = 'AES-256-GCM';
export const DEFAULT_CHUNK = 64 * 1024;
const MIN_CHUNK = 16, MAX_CHUNK = 16 * 1024 * 1024, MAX_HEADER = 1 << 20, TAG = 16, MAC = 32, SALT = 16, DEK = 32;

export class RWPError extends Error { constructor(m: string) { super(m); this.name = new.target.name; } }
export class NotRWPError extends RWPError {}
export class NoIdentityError extends RWPError {}
export class HeaderMACError extends RWPError {}
export class PayloadError extends RWPError {}
export class NotForMe extends Error {}

export interface Recipient { type: string; kid?: string; enc?: Uint8Array; wrapped: Uint8Array }
export interface Header {
  version: number; policy: string; aead: string; chunk: number; salt: Uint8Array;
  created?: string; recipients: Recipient[]; meta: Record<string, string>;
}
export interface Wrapper { wrap(dek: Uint8Array): Recipient }
export interface Unwrapper { unwrap(r: Recipient): Uint8Array }

const te = new TextEncoder(), td = new TextDecoder();
const b64 = (b: Uint8Array) => Buffer.from(b).toString('base64');
const unb64 = (s?: string) => (s ? new Uint8Array(Buffer.from(s, 'base64')) : new Uint8Array());

function eq(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

const derive = (dek: Uint8Array, salt: Uint8Array, info: string) => hkdf(sha256, dek, salt, te.encode(info), 32);
const headerMac = (dek: Uint8Array, salt: Uint8Array, authed: Uint8Array) => hmac(sha256, derive(dek, salt, 'rewrap/v1/header'), authed);

function nonce(counter: number, last: boolean): Uint8Array {
  const n = new Uint8Array(12);
  new DataView(n.buffer).setBigUint64(3, BigInt(counter));
  n[11] = last ? 1 : 0;
  return n;
}

export class KEMRecipient implements Wrapper {
  constructor(readonly scheme: Scheme, readonly kid: string, readonly publicKey: Uint8Array) {}
  wrap(dek: Uint8Array): Recipient {
    const { sharedSecret, enc } = this.scheme.encapsulate(this.publicKey);
    const wrapped = gcm(sharedSecret, new Uint8Array(12), te.encode('rewrap/v1/wrap/' + this.scheme.name)).encrypt(dek);
    return { type: this.scheme.name, kid: this.kid, enc, wrapped };
  }
}

export class KEMIdentity implements Unwrapper {
  constructor(readonly scheme: Scheme, readonly kid: string, readonly privateKey: Uint8Array) {}
  unwrap(r: Recipient): Uint8Array {
    if (r.type !== this.scheme.name || (this.kid && r.kid && r.kid !== this.kid)) throw new NotForMe();
    try {
      const ss = this.scheme.decapsulate(this.privateKey, r.enc ?? new Uint8Array());
      const dek = gcm(ss, new Uint8Array(12), te.encode('rewrap/v1/wrap/' + r.type)).decrypt(r.wrapped);
      if (dek.length !== DEK) throw new NotForMe();
      return dek;
    } catch {
      throw new NotForMe();
    }
  }
}

function headerJSON(h: Header): Uint8Array {
  const d: Record<string, unknown> = { v: h.version, policy: h.policy, aead: h.aead, chunk: h.chunk, salt: b64(h.salt) };
  if (h.created) d.created = h.created;
  d.recipients = h.recipients.map(r => {
    const o: Record<string, string> = { type: r.type };
    if (r.kid) o.kid = r.kid;
    if (r.enc && r.enc.length) o.enc = b64(r.enc);
    o.wrapped = b64(r.wrapped);
    return o;
  });
  if (Object.keys(h.meta).length) d.meta = h.meta;
  return te.encode(JSON.stringify(d));
}

function writeHeader(h: Header, dek: Uint8Array): Uint8Array {
  const js = headerJSON(h);
  if (js.length > MAX_HEADER) throw new RWPError('rwp: header too large');
  const len = new Uint8Array(4);
  new DataView(len.buffer).setUint32(0, js.length);
  const authed = concat(MAGIC, len, js);
  return concat(authed, headerMac(dek, h.salt, authed));
}

export function isRWP(b: Uint8Array): boolean { return b.length >= 4 && eq(b.subarray(0, 4), MAGIC); }

export function headerLength(b: Uint8Array): number {
  if (b.length < 8 || !isRWP(b)) throw new NotRWPError('rwp: not an RWP v1 file');
  return 8 + new DataView(b.buffer, b.byteOffset).getUint32(4) + MAC;
}

function parseRaw(b: Uint8Array): { header: Header; authed: Uint8Array; mac: Uint8Array; end: number } {
  if (b.length < 8 || !isRWP(b)) throw new NotRWPError('rwp: not an RWP v1 file');
  const n = new DataView(b.buffer, b.byteOffset).getUint32(4);
  if (n === 0 || n > MAX_HEADER || b.length < 8 + n + MAC) throw new NotRWPError('rwp: truncated header');
  let d: any;
  try { d = JSON.parse(td.decode(b.subarray(8, 8 + n))); } catch { throw new NotRWPError('rwp: bad header'); }
  const header: Header = {
    version: d.v, policy: d.policy ?? '', aead: d.aead, chunk: d.chunk, salt: unb64(d.salt), created: d.created,
    meta: d.meta ?? {},
    recipients: (d.recipients ?? []).map((r: any) => ({ type: r.type, kid: r.kid ?? '', enc: unb64(r.enc), wrapped: unb64(r.wrapped) })),
  };
  if (header.version !== 1) throw new RWPError(`rwp: unsupported version ${header.version}`);
  if (header.aead !== AEAD) throw new RWPError('rwp: unsupported AEAD');
  if (!Number.isInteger(header.chunk) || header.chunk < MIN_CHUNK || header.chunk > MAX_CHUNK) throw new RWPError('rwp: invalid chunk size');
  if (header.salt.length !== SALT) throw new RWPError('rwp: invalid salt');
  if (!header.recipients.length) throw new RWPError('rwp: no recipients');
  return { header, authed: b.subarray(0, 8 + n), mac: b.subarray(8 + n, 8 + n + MAC), end: 8 + n + MAC };
}

function openHeader(b: Uint8Array, ids: Unwrapper[]) {
  const raw = parseRaw(b);
  for (const r of raw.header.recipients) {
    for (const id of ids) {
      let dek: Uint8Array;
      try { dek = id.unwrap(r); } catch { continue; }
      if (!eq(raw.mac, headerMac(dek, raw.header.salt, raw.authed))) throw new HeaderMACError('rwp: header authentication failed');
      return { ...raw, dek };
    }
  }
  throw new NoIdentityError('rwp: no identity can unwrap this file');
}

/** Parse the header without keys. Not authenticated: inventory only. */
export function readHeader(b: Uint8Array): Header { return parseRaw(b).header; }

export interface EncryptOptions { policy: string; meta?: Record<string, string>; chunkSize?: number }

export function encrypt(plaintext: Uint8Array, recipients: Wrapper[], opts: EncryptOptions): Uint8Array {
  if (!recipients.length) throw new RWPError('rwp: at least one recipient is required');
  const chunk = opts.chunkSize ?? DEFAULT_CHUNK;
  if (chunk < MIN_CHUNK || chunk > MAX_CHUNK) throw new RWPError('rwp: chunk size out of range');
  const dek = randomBytes(DEK), salt = randomBytes(SALT);
  const header: Header = {
    version: 1, policy: opts.policy, aead: AEAD, chunk, salt, meta: { ...(opts.meta ?? {}) },
    created: new Date().toISOString().replace(/\.\d+Z$/, 'Z'), recipients: recipients.map(r => r.wrap(dek)),
  };
  const key = derive(dek, salt, 'rewrap/v1/payload');
  const parts = [writeHeader(header, dek)];
  for (let off = 0, i = 0; ; off += chunk, i++) {
    const last = off + chunk >= plaintext.length;
    parts.push(gcm(key, nonce(i, last)).encrypt(plaintext.subarray(off, Math.min(off + chunk, plaintext.length))));
    if (last) break;
  }
  return concat(...parts);
}

export function decrypt(ciphertext: Uint8Array, ids: Unwrapper[]): { header: Header; plaintext: Uint8Array } {
  const { header, dek, end } = openHeader(ciphertext, ids);
  const key = derive(dek, header.salt, 'rewrap/v1/payload');
  const body = ciphertext.subarray(end);
  const size = header.chunk + TAG;
  const out: Uint8Array[] = [];
  for (let off = 0, i = 0; ; off += size, i++) {
    const piece = body.subarray(off, off + size);
    const last = off + size >= body.length;
    if (piece.length < TAG || (last && piece.length === TAG && i > 0)) throw new PayloadError('rwp: payload truncated');
    try { out.push(gcm(key, nonce(i, last)).decrypt(piece)); } catch { throw new PayloadError('rwp: payload authentication failed'); }
    if (last) break;
  }
  return { header, plaintext: concat(...out) };
}

export function rewrap(ciphertext: Uint8Array, ids: Unwrapper[], recipients: Wrapper[], opts: { policy: string; meta?: Record<string, string> }): Uint8Array {
  if (!recipients.length) throw new RWPError('rwp: at least one recipient is required');
  const { header, dek, end } = openHeader(ciphertext, ids);
  const next: Header = { ...header, policy: opts.policy, meta: opts.meta ?? header.meta, recipients: recipients.map(r => r.wrap(dek)) };
  return concat(writeHeader(next, dek), ciphertext.subarray(end));
}
