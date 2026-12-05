# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub:
**Security → Report a vulnerability** on this repository
(https://github.com/miteshpant/rewrap/security/advisories/new).
Do not open public issues for security problems.

You will get an acknowledgement within 3 working days. Fixes for confirmed
issues are released as soon as they are ready, with an advisory crediting the
reporter (unless you prefer otherwise).

## Scope

In scope: the RWP format and its implementations, key handling, the scanner
(including crashes on malicious input), migration safety (any path that can
lose or corrupt data), the server and agent.

## Crashes found by fuzzing

A scheduled workflow fuzzes these parsers daily: the RWP format, OpenPGP messages and key rings, age files and recipients,
hybrid signature envelopes, policy and planning files, the scanner's
detectors and archive reader, library detection, the Go misuse checker, CBOM
import, readiness target lists, SSH key-exchange messages from probed servers,
endpoint targets, and keyring files and imported public keys.
Not fuzzed yet: TLS handshakes (parsed by Go's crypto/tls), JSON from the
control plane API and from KMS providers (parsed by encoding/json into fixed
types). Crashes reachable from
input on disk, the network or the API are treated as security issues: fixed
first, disclosed in an advisory with the fix, and added to the seed corpus as
regression tests. Maintainers triage fuzzing failures within 3 working days.

## Verifying releases

Releases carry SLSA build provenance, an SBOM, and Sigstore-signed checksums,
and binaries are reproducible. See docs/verify.md or run
`rewrap version --verify`.

## Current status

- No external cryptographic audit has been done yet. One is planned before 1.0;
  scope and materials are in docs/threat-model.md.
- All primitives come from the Go standard library: `crypto/mlkem`
  (ML-KEM-768, FIPS 203), `crypto/ecdh` (X25519), `crypto/aes` +
  `crypto/cipher` (AES-256-GCM), `crypto/sha3`, `crypto/hkdf`, `crypto/hmac`.
  Rewrap implements no primitive itself.
- The local keyring stores private keys unencrypted in a file with mode 0600.
  It is meant for development and single hosts; use a KMS-backed provider in
  production.
- Header metadata (`meta`) is authenticated but **not encrypted**.

## Design choices you may want to review

- Hybrid KEM combiner: `SHA3-256(label || ss_mlkem || ss_x25519 || eph_pk || pk_x25519)`,
  modelled on X-Wing (spec/RWP-v1.md).
- DEK wrapping uses AES-256-GCM with a fixed nonce under a key that is fresh
  for every wrap.
- Payload chunks use a counter nonce with a last-chunk flag (STREAM), so
  truncation and extension are detected.
