# RWP v1: the Rewrap ciphertext format

Status: **draft 1** (2026-12). License: [CC-BY-4.0](https://creativecommons.org/licenses/by/4.0/).
The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## Goals

1. **Upgradeable.** The algorithm protecting the data key can be replaced
   without decrypting or rewriting the payload ("rewrap").
2. **Post-quantum by default.** The default recipient type is a hybrid of
   X25519 and ML-KEM-768 (FIPS 203): secure while either holds.
3. **Inventory without keys.** Policy, algorithms and key IDs are readable
   without any key, so scanners can find what needs upgrading.
4. **Streaming.** Files of any size are encrypted and decrypted in constant
   memory, and truncation is detected.

Non-goals: hiding who a file is encrypted to (key IDs are visible on
purpose), compression, signatures (a separate format, RWS v1, in `spec/RWS-v1.md`).

## Layout

```
offset  size   field
0       4      magic       "RWP" 0x01
4       4      header_len  uint32, big-endian, 1..1048576
8       n      header      UTF-8 JSON object (n = header_len)
8+n     32     header_mac  HMAC-SHA256
40+n    ...    payload     STREAM of AES-256-GCM chunks
```

## Header

The header is a JSON object. Readers MUST ignore unknown members.

| Member | Type | Required | Meaning |
| --- | --- | --- | --- |
| `v` | integer | yes | Format version, `1` |
| `policy` | string | yes | Name of the policy the file claims to meet |
| `aead` | string | yes | Payload AEAD. Only `"AES-256-GCM"` is defined |
| `chunk` | integer | yes | Plaintext chunk size in bytes, 16..16777216. Default 65536 |
| `salt` | base64 (std, padded) | yes | 16 random bytes |
| `created` | string | no | RFC 3339 timestamp |
| `recipients` | array | yes | At least one recipient (below) |
| `meta` | object of strings | no | Application metadata, authenticated but not encrypted |

A recipient is:

| Member | Type | Meaning |
| --- | --- | --- |
| `type` | string | Recipient type (below) |
| `kid` | string | Key identifier, optional |
| `enc` | base64 | Encapsulation (type-specific), optional |
| `wrapped` | base64 | The wrapped data key |

**Metadata is not encrypted.** Do not put secrets in `meta`.

## Keys

Each file has a fresh 32-byte random **data key** (DEK). Two subkeys are
derived with HKDF-SHA256 (RFC 5869), using the header `salt` as HKDF salt:

```
header_key  = HKDF-SHA256(ikm=DEK, salt=salt, info="rewrap/v1/header",  L=32)
payload_key = HKDF-SHA256(ikm=DEK, salt=salt, info="rewrap/v1/payload", L=32)
```

## Header MAC

```
header_mac = HMAC-SHA256(header_key, magic || header_len || header)
```

The MAC is computed over the exact bytes as stored, so no JSON
canonicalization is needed. A reader MUST unwrap the DEK, verify the MAC in
constant time, and MUST NOT release any plaintext if verification fails.

## Payload (STREAM)

The plaintext is split into chunks of exactly `chunk` bytes, except the last,
which holds 0..`chunk` bytes. The last chunk MAY be empty only when the whole
plaintext is empty. Chunk *i* (from 0) is sealed as:

```
nonce_i = uint88_be(i) || last_flag        (12 bytes; last_flag = 0x01 for the final chunk, else 0x00)
ct_i    = AES-256-GCM-Seal(payload_key, nonce_i, chunk_i, aad = "")
```

`ct_i` includes the 16-byte tag. Readers detect the final chunk by length (or
end of input) and MUST fail if it does not authenticate with `last_flag = 1`;
this detects truncation and appended data.

## Recipient types

### `X25519MLKEM768` (default, post-quantum hybrid)

```
public key    = X25519 pk (32) || ML-KEM-768 encapsulation key (1184)
private key   = X25519 sk (32) || ML-KEM-768 seed d||z (64)
enc           = ephemeral X25519 pk (32) || ML-KEM-768 ciphertext (1088)

ss_X = X25519(eph_sk, pk_X)
(ss_M, ct_M) = ML-KEM-768.Encaps(ek)
kek  = SHA3-256("rewrap/v1/kem/X25519MLKEM768" || ss_M || ss_X || eph_pk || pk_X)
wrapped = AES-256-GCM-Seal(kek, nonce = 0^96, DEK, aad = "rewrap/v1/wrap/X25519MLKEM768")
```

The combiner follows the structure of X-Wing (draft-connolly-cfrg-xwing-kem)
with a Rewrap-specific label. Because `kek` is unique per wrap, the fixed
nonce is safe.

### `X25519` (classical, deprecated)

Same as above without ML-KEM:
`kek = SHA3-256("rewrap/v1/kem/X25519" || ss_X || eph_pk || pk_X)`,
`aad = "rewrap/v1/wrap/X25519"`. It exists so legacy data can be represented
and upgraded. New data SHOULD NOT use it.

### `P256MLKEM768` (hybrid, FIPS-approved components)

As `X25519MLKEM768` with ECDH P-256 in place of X25519: public key =
uncompressed P-256 point (65) || ML-KEM-768 encapsulation key (1184); private
key = P-256 scalar (32) || ML-KEM-768 seed (64); `enc` = ephemeral point (65)
|| ML-KEM-768 ciphertext (1088);
`kek = SHA3-256("rewrap/v1/kem/P256MLKEM768" || ss_M || ss_P || eph_pk || pk_P)`.

### `MLKEM1024` (the CNSA 2.0 KEM)

Public key = ML-KEM-1024 encapsulation key (1568); private key = seed (64);
`enc` = ciphertext (1568); `kek = SHA3-256("rewrap/v1/kem/MLKEM1024" || ss || enc)`.

ML-KEM-1024 and AES-256 are the CNSA 2.0 choices, but a file using this
type is not fully CNSA 2.0 conformant: CNSA 2.0 allows only SHA-384 and
SHA-512, and RWP v1 uses SHA3-256 in this combiner and HKDF-SHA256 and
HMAC-SHA256 for the payload key and header MAC under every recipient type.
A format revision is needed to change that.

### `kms:<provider>`

The DEK is wrapped by an external key management service (for example
`kms:aws`, `kms:gcp`, `kms:azure`, `kms:vault`). `kid` names the KMS key and
`wrapped` is the service's ciphertext. Symmetric KMS keys with 256-bit
strength are considered quantum-resistant.

## Key IDs

For KEM keys, `kid = "rk_" || hex(SHA-256(type || 0x00 || public_key))[0:16]`.

## Rewrap

To change policy or recipients, an implementation unwraps the DEK, writes a
new header (new `policy`, new `recipients`, same `salt`, `chunk` and `aead`)
with a new MAC, and copies the payload unchanged. It SHOULD verify the new
file by decrypting it before replacing the old one.

A rewrap keeps the DEK. Whoever holds a copy of the file from before the
rewrap and can unwrap the DEK from one of its old recipients (for example by
breaking a classical recipient key) can decrypt the rewrapped file as well.
To protect against "harvest now, decrypt later" when older copies may exist,
implementations SHOULD re-encrypt with a fresh DEK and salt instead.

A rewrap also cannot revoke anyone: a removed recipient who unwrapped the DEK
before keeps it, and can still read the rewrapped file and add themselves
back to its header. Because the MAC and payload key depend only on the DEK
and `salt`, the old header with its MAC is also a valid header for the new
file: someone who can write to storage can put it back (for example, to
restore a classical recipient) without readers noticing. To remove a
recipient, re-encrypt.

## Authenticity

The header MAC is keyed from the DEK, so it authenticates a file against
anyone who cannot unwrap the DEK. It does not authenticate the file among its
recipients: any recipient can write a new header and payload that every other
recipient accepts. RWP v1 provides confidentiality to its recipients, not
proof of who wrote a file. When the origin matters, sign the file (Rewrap's
hybrid signatures: `rewrap sign`).

## Limits

A reader SHOULD refuse a header whose JSON has two keys in one object that
differ only in letter case or repeat, more than 1024 recipients, or more than
256 `meta` entries. Letter case here is Unicode simple case folding, as some
JSON decoders match member names to fields: `recipientſ` (with U+017F) and
`recipients` are the same key to them. A reader SHOULD also refuse a key
that case folding changes into a different lower-case string, since such a
key is a known member to one reader and an unknown one to another. A writer MUST refuse an X25519 public key that is not in
canonical form (top bit set, or not below 2^255 - 19).

## Compliance

A file is compliant with a policy when its `policy` equals the policy name and
**every** recipient has the policy's recipient type. One classical recipient
makes the whole file quantum-vulnerable.

## Test vectors

`spec/vectors/` holds files produced by the reference implementation with
the keys needed to open them:

- `rwp-v1.json`: `X25519MLKEM768` and `X25519` recipients. Every SDK runs
  them in CI.
- `rwp-v1-p256mlkem768-mlkem1024.json`: `P256MLKEM768` (`pq-fips`) and
  `MLKEM1024` (`cnsa2`) recipients, for implementations that support those
  types (today the Go implementation). Its KIDs follow the formula in
  [Key IDs](#key-ids); those in `rwp-v1.json` are fixed labels.

Both files are frozen: a change to the format gets a new format version
and new vectors.
