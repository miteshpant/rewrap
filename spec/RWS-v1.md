# RWS v1: Rewrap detached signatures

Status: **draft 1** (2026-12). License: [CC-BY-4.0](https://creativecommons.org/licenses/by/4.0/).
The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

This document describes the detached signature envelope written by
`rewrap sign` (file `<document>.rws`) and checked by `rewrap verify`, as the
Go implementation (`pkg/sig`) produces and checks it.

## Goals

1. **Post-quantum by default.** The default scheme signs with Ed25519 and
   ML-DSA-65 (FIPS 204); both signatures must verify.
2. **Re-anchoring.** A signature can countersign existing (usually
   classical) signature or timestamp files by their hash, so evidence that
   they existed is protected by a post-quantum signature.
3. **Reproducible without JSON canonicalization.** What is signed is a
   line-based statement built from the envelope's fields, not the JSON.

Non-goals: a trusted time (the `signed` time is set by the signer and proves
nothing on its own), certificate chains, and conformance with
draft-ietf-lamps-pq-composite-sigs (the hybrid below is Rewrap's own
composite).

## Envelope

A UTF-8 JSON object. Binary values are base64 with padding (RFC 4648 §4).

| Member | Type | Meaning |
| --- | --- | --- |
| `rws` | number | Format version: `1`. Readers MUST refuse other values. |
| `alg` | string | Signature scheme: `Ed25519MLDSA65` or `Ed25519`. |
| `kid` | string | Key ID of the signing key (see [Key IDs](#key-ids)). May be empty. |
| `name` | string | Name of the signed document, informational. May be absent. |
| `signed` | string | Signing time, RFC 3339 in UTC (`2026-12-01T00:00:00Z`), set by the signer. |
| `sha512` | base64 | SHA-512 of the document (64 bytes). |
| `anchors` | array | Optional. Countersigned files: objects with `name` (string) and `sha512` (base64, SHA-512 of the file's bytes). |
| `public` | base64 | Optional. The signer's public key, for convenience only: trust comes from a keyring, never from this field. |
| `sig` | base64 | Signature over the statement. |

Readers ignore other members.

## Statement

The signature covers this byte string (UTF-8, each line ending in a single
`\n`, no trailing data):

```
rewrap-signature-v1
alg:<alg>
kid:<kid>
name:<name>
signed:<signed>
sha512:<base64 of sha512>
anchor:<anchor name>:<base64 of anchor sha512>     (one line per anchor, in envelope order)
```

`<kid>` and `<name>` are empty strings when absent.

- A signer MUST replace every `\n` in the document name with a space before
  storing it in `name` and building the statement.
- A signer MUST NOT sign an anchor whose name contains `\n` (the Go
  implementation refuses).
- A verifier MUST treat an envelope whose `name` or any anchor `name`
  contains `\n` as INVALID. The statement writes such a newline as a space,
  so without this rule an anchor could be renamed (for example to
  `old\nsig.asc`) without breaking the signature, and then simply not be
  found.

Base64 never contains `:`, so the last `:` of an anchor line separates the
name from the hash.

## Schemes

### `Ed25519MLDSA65` (hybrid, post-quantum)

```
private key = Ed25519 seed (32) || ML-DSA-65 seed ξ (32)
public key  = Ed25519 public key (32) || ML-DSA-65 public key (1952)
signature   = Ed25519 signature (64) || ML-DSA-65 signature (3309)

m = "rewrap/v1/sig/Ed25519MLDSA65" || 0x00 || statement
```

- Ed25519 (RFC 8032) signs `m`; the key pair is derived from the seed.
- ML-DSA-65 (FIPS 204) signs `m` with context string `rewrap/v1` (hedged
  signing); the key pair is ML-DSA.KeyGen_internal(ξ).
- A verifier MUST check both signatures and accept only if both verify.

### `Ed25519` (classical)

```
private key = Ed25519 seed (32); public key (32); signature (64)
m = "rewrap/v1/sig/Ed25519" || 0x00 || statement
```

It exists for legacy material. A quantum attacker can forge it; verifiers
report it as classical, and `rewrap verify --require-pq` rejects it.

## Key IDs

`kid = "rk_" || hex(SHA-256(alg || 0x00 || public_key))[0:16]`, as for RWP
keys.

## Verification

1. Parse the envelope; refuse `rws` other than 1 and unknown `alg` values.
2. Find the public key by `kid` in a trusted keyring. Its scheme MUST equal
   `alg` (otherwise INVALID: this stops a hybrid signature being presented
   as its Ed25519 half). Using `public` instead proves integrity only, not
   who signed.
3. If `name` or an anchor name contains `\n`: INVALID.
4. Verify `sig` over the statement with the scheme of `alg`.
5. Compute SHA-512 of the document; it MUST equal `sha512`.
6. For each anchor whose file is available: its SHA-512 MUST equal the
   anchor's `sha512`, otherwise INVALID. An anchor whose file is not
   available is reported as not checked; the signature can still be valid.

`rewrap verify` looks for anchor files next to the envelope, by name, and
does not read names that leave that folder (`..`, absolute paths).
