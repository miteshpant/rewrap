# Threat model

Rewrap handles keys and sensitive data, so this page says what it protects,
against whom, and where the limits are. It covers the RWP format, the CLI and
SDKs, the migration engine, the agent and the control plane. Findings from
this model become tests; the table at the end lists them.

## What we protect

| Asset | Why it matters |
| --- | --- |
| Plaintext data | The reason for everything else. |
| Private keys and KMS access | Whoever holds them reads the data. |
| Integrity of encrypted files | Silent corruption or substitution is as bad as disclosure for backups and evidence. |
| Availability of the data during migration | A migration that loses or corrupts files is worse than no migration. |
| The inventory and plan | Wrong findings lead to wrong priorities; tampered audit logs hide misuse. |

## Who we defend against

1. **A future quantum adversary** that recorded ciphertext today
   ("harvest now, decrypt later") and can break RSA, ECDH and ECDSA later.
2. **Someone with access to stored files**: can read, modify, truncate,
   reorder or replace them.
3. **A malicious or malformed input author**: files planted for the scanner,
   crafted OpenPGP, age or RWP messages, policy or planning files.
4. **A compromised or malicious control plane** (server, its database, or a
   rogue administrator).
5. **A network attacker** between agent and server, or between the scanner and
   the endpoints it probes.
6. **A supply chain attacker** who tampers with releases or dependencies.

Out of scope: an attacker who controls the host where keys are used (the
agent host, a CLI user's machine); side channels in the Go standard library;
the security of third-party KMS and HSM services themselves.

## Boundaries and controls

### Format (RWP v1)

- Hybrid KEM (X25519 + ML-KEM-768 by default): data stays confidential unless
  **both** components are broken. Primitives come from the Go standard
  library; Rewrap implements none.
- The header is authenticated with an HMAC keyed from the data key; payload
  chunks use AES-256-GCM with a counter nonce and last-chunk flag (STREAM), so
  modification, truncation, reordering and extension are detected.
- Header metadata is authenticated **but not encrypted**. Do not put secrets
  in `meta`.
- Migration re-encrypts with a fresh data key by default. A header-only
  rewrap (`--header-only`) keeps the data key and payload: anyone holding a
  copy from before the upgrade can decrypt the upgraded file too once the old
  key is broken, so it is only for data with no older copies. Either way,
  older copies (backups, previous object versions, recordings) remain
  protected only by the old key.

### Migration engine

- Every write goes to a temporary object, is decrypted again with the new key
  and compared by SHA-256 with the original plaintext, and only then replaces
  the original (atomic rename, or a conditional `If-Match` PUT on S3), and only
  if the original is unchanged since migration read it, so a concurrent
  writer's newer content is never overwritten. Replacements keep the file's
  mode, owner, group and extended attributes; hard-linked files are refused
  rather than split. Any failure leaves the
  original untouched.
- A journal makes interrupted runs resume without redoing work.
- OpenPGP and age upgrades refuse classical recipients, and refuse to replace
  a file they cannot verify with a key supplied for that purpose.
- Signed OpenPGP messages lose the sender's signature when re-encrypted; the
  migration reports this per file, and `--keep-original` keeps originals.

### Signatures

- `rewrap verify` trusts a signer only through a key you hold (the keyring)
  or a key ID you name with `--signer`, learned from the signer out of band.
  The public key embedded in an `.rws` file is a convenience: anyone can
  change a document and sign it again with a new key, which then embeds
  itself. `--embedded-key` on its own therefore prints `unauthenticated:`,
  not `valid:`, and exits 1, so a script never takes it for a verified
  signature. Add `--integrity-only` to accept it as a check for accidental
  corruption (exit 0); it never satisfies `--require-pq`. With `--signer rk_…` the
  embedded key must have that ID. Anchored signatures are looked up by name
  next to the `.rws` file; one that is not found is reported on stderr, and
  `--require-anchors` makes it an error. A key ID is a 64-bit fingerprint of the
  key; importing the signer's public key into the keyring is the stronger
  check.

### Scanner

- All parsers treat input as hostile: they read a bounded head of each object,
  never execute content, and never follow references in it to the network.
  The parsers listed under fuzzing below are fuzzed daily.
- The database scanner samples rows and never writes (its store refuses
  writes). Give it a read-only database account anyway.
- Endpoint probes complete handshakes only; they send no application data.

### Agent: the security boundary

The agent assumes the server may be compromised.

- It touches only locations in its own `sources` list (including local
  `source_lists` files, read at start-up from the agent's own disk), whatever
  a job says:
  filesystem paths are compared after resolving symlinks, database sources
  must match exactly, and credentials in sources are never sent to the
  server or logged.
- It migrates only if its local config says `allow_migrate: true`.
- **It refuses to migrate to a policy that is not post-quantum** (deprecated
  or classical, such as `legacy-x25519`) unless its local config says
  `allow_classical_targets: true`. Without this, a compromised server could
  define a classical policy and push a "migration" that downgrades data.
  Only KMS types that wrap with a symmetric key count as post-quantum
  (`kms:azure-rsa` does not), and built-in policy names cannot be redefined.
  Dry runs to any policy are still allowed: they change nothing.
- Keys stay on the agent host. The server never receives keys or
  plaintext, only findings (locations, formats, algorithms, key IDs).
  Credentials in source URLs (database passwords, URL user info) are redacted
  before sources are reported, but whoever writes the agent's config holds
  them, and the server learns hostnames, bucket and database names.
- What a compromised server *can* still do: see the agent's findings, queue
  scans and post-quantum migrations within the allowlist, and withhold or
  alter results it shows to users.

### Control plane

- Tokens are random 256-bit values stored as SHA-256 hashes; agent tokens
  cannot call user APIs and vice versa.
- Roles (viewer, operator, admin) gate every route; browser sessions use
  HttpOnly, SameSite cookies plus a CSRF header for writes.
- The audit log is hash-chained, and its head (count and last hash) is
  sealed with an HMAC key kept in a file outside the database;
  `GET /api/v1/audit/verify` detects edits, deletions anywhere in the chain
  including the newest entries, and a rewritten chain. Someone who can read
  both the database and the key file can still rewrite everything, and
  putting back an older copy of the whole database (a rollback) still
  verifies: forward the log to a SIEM (audit forwarding) to keep an
  external copy. A missing head is reported as tampering: every server
  seals the log when it starts. Deleting the whole log and its head while
  the server is stopped cannot be detected from the database alone; the
  server then seals the log again with an `audit.resealed` entry and the
  verify endpoint reports `resealed` and when, instead of a plain valid
  chain. Deleting the newest entries and the head while the server is
  stopped is reported the same way. Removing that entry later breaks the
  chain.
- Backups carry an HMAC under the audit key, and a restore checks it and the
  restored audit log before it commits anything; restores are audited.
- Policy and planning files are validated strictly; uploads are size-limited.
- Serve the control plane over TLS (`--tls-cert`) or behind a TLS proxy.

### Supply chain

- Releases are built in GitHub Actions with `-trimpath`, no VCS stamping and
  empty build IDs, so the same commit and Go version produce identical
  binaries; CI checks this on every change.
- Release archives carry SLSA build provenance and an SBOM attestation; the
  checksum file is signed with Sigstore (keyless, tied to the release
  workflow); container images are signed and carry provenance and an SBOM.
  See [Verify a release](verify.md).
- Binaries include about 45 third-party Go modules (91 in the full module
  graph, most of them the AWS SDK), listed with their licenses in
  `THIRD_PARTY_NOTICES.md`. They are pinned in `go.sum`, updated through
  reviewed Dependabot pull requests, and checked with `govulncheck` in CI.
  GitHub Actions are pinned to commit SHAs.

## Known limitations

- **Recipients can forge files for each other.** An RWP file's MAC is keyed
  from its data key, so any recipient can write a new file every other
  recipient accepts. RWP gives confidentiality, not proof of origin: sign
  files when the author matters ([RWP spec](spec.md#authenticity)).
- **Header-only rewrap cannot revoke, and can be rolled back.** It keeps the
  data key, so a removed recipient can still read the file, and the old
  header can be put back unnoticed. Migrations re-encrypt by default; use
  header-only rewrap only where that is understood.
- **Decryption streams.** Plaintext is written as chunks are authenticated;
  a truncated or tampered file fails, but only after earlier chunks were
  written. Migrations, and the CLI writing to a file, use a private
  temporary file kept only if decryption succeeds and removed on failure; decrypting to standard output streams,
  so a pipeline must check the exit code before using the output.

- **No external cryptographic audit yet.** The format and code have not been
  reviewed by an independent party. Until then, treat Rewrap as unaudited.
  Our own [pre-audit review](pre-audit-review.md) lists what we found and
  fixed before asking for one.
- **The server chooses how agents migrate.** An administrator or operator
  can ask an agent for a header-only rewrap, which keeps the data key (see
  above). It is an explicit option, recorded in the audit log.
- The local keyring stores private keys unencrypted (mode 0600). Use a KMS or
  HSM provider in production.
- Post-quantum OpenPGP and age outputs follow new standards; not every reader
  supports them yet (see [Migrating](migrating.md)).
- The scanner reports what it can identify from file contents and metadata;
  absence of findings is not proof of absence of cryptography.
- FIPS mode runs Rewrap's cryptography in the Go Cryptographic Module (the
  validated v1.0.0 module only in a `make fips` build, not in the release
  binaries). The algorithms are approved, but RWP's GCM nonces and hybrid
  combiner are not approved constructions, and strict `fips140=only` is
  refused (see [FIPS 140-3](fips.md)).

## Continuous fuzzing and crash triage

These parsers have Go fuzz targets: the RWP format, OpenPGP messages and key rings, age files and recipients,
hybrid signature envelopes, policy and planning files, the scanner's
detectors and archive reader, library detection, the Go misuse checker, CBOM
import, readiness target lists, SSH key-exchange messages from probed servers,
endpoint targets, and keyring files and imported public keys. A scheduled workflow
runs all targets daily and keeps the corpus between runs. Not fuzzed yet: TLS
handshakes (Go's crypto/tls does the parsing), and JSON from the control
plane API and from KMS providers (decoded by encoding/json into fixed types,
with size limits).

A crash fails the workflow and keeps the crashing input as a short-lived
artifact. Maintainers triage within 3 working days. Crashes that can be
triggered by an attacker (any panic or hang on input from disk, the network
or the API) are handled as security issues under the
[security policy](https://github.com/miteshpant/rewrap/blob/main/SECURITY.md):
fixed first, disclosed in an advisory with the fix, and the input added to the
seed corpus as a regression test.

## External review

Preparation for an independent review:

- **Scope:** the RWP v1 specification, `pkg/kem`, `pkg/rwp`, `pkg/sig`,
  `pkg/migrate` (data-loss paths), the agent's boundary checks, and the
  server's authentication and audit chain.
- **Materials:** the [specification](spec.md), this threat model, test
  vectors (`spec/vectors`), fuzz targets, and cross-language interoperability
  tests.
- **Status:** not yet commissioned. The review package, with the scope in
  priority order and the questions we want answered, is in
  [Independent review](audit.md). This page and the README will link the
  report when one is published.

## Threats turned into tests

| Threat | Test |
| --- | --- |
| Modified or truncated RWP file decrypts | `FuzzDecrypt`, `pkg/rwp` tamper tests |
| Forged hybrid signature verifies | `FuzzEnvelope`, `pkg/sig` tests |
| Migration replaces a file it could not verify | `pkg/migrate` OpenPGP and age safety tests |
| Compromised server reaches outside the allowlist | `TestAgentEnforcesItsOwnAllowlist` |
| Compromised server migrates without permission | `TestMigrateRefusedWhenNotAllowed` |
| Compromised server pushes a downgrade | `TestAgentRefusesDowngrade` |
| Classical age recipient slips into an upgrade | `FuzzRecipients` |
| Audit log edited | server audit verification tests |
| Release binaries differ from source | `scripts/repro-check.sh` (Reproducible build workflow) |
