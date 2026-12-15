# Independent review: scope and materials

Rewrap has not been reviewed by an independent party. This page is the
package for one: what to review, in what order, with which questions, and
what already exists to help. It is written for auditors, and for programs
that fund audits of freely available security software.

**Status:** not commissioned. When a review is published, the report, the
fixes and their tests will be linked here and from the README.

## Why it matters

Organizations already run the read-only scanner. They will not let Rewrap
rewrite encrypted data until an independent review covers the parts that
handle keys and replace files. That is the scope below.

## Scope, in priority order

| # | Component | Size | What it does |
| --- | --- | --- | --- |
| 1 | `spec/RWP-v1.md` | 164 lines | The RWP v1 file format: header, recipients, key wrapping, chunked AEAD |
| 2 | `pkg/kem/kem.go` | 410 lines | Hybrid KEMs: X25519 + ML-KEM-768 and P-256 + ML-KEM-768, and their combiner |
| 3 | `pkg/rwp/rwp.go`, `pkg/rwp/kemwrap.go` | 470 lines | The RWP implementation: header MAC, key derivation, chunk nonces, data-key wrapping, rewrap without re-encryption |
| 4 | `pkg/migrate/migrate.go` | 937 lines | Migration engine: re-key, verify-before-replace, conditional replace, journal, metadata preservation |
| 5 | `pkg/pgp/pgp.go`, `pkg/agex/agex.go`, `pkg/cmsx/`, `pkg/zipx/` | 2,011 lines | In-place upgrades of OpenPGP, age, CMS (S/MIME) and ZIP files, and the checks before replacing them |
| 6 | `agent/agent.go` | 739 lines | The agent: the security boundary between the server and the data (allowlist, symlinks, downgrade refusal) |
| 7 | `pkg/sig/sig.go` | 298 lines | Hybrid signature envelopes (Ed25519 + ML-DSA-65) |
| 8 | `server/` (authentication, roles, audit chain, `backup.go`) | | Sessions and tokens, role checks, the hash-chained audit log and its sealed head, backup and restore |
| 9 | Access control: `server/scope*.go`, `pkg/plan/scope.go`, `ee/access/`, `ee/scim/`, `server/tenants/` | 1,779 lines | Access limited to some applications (fail-closed routes), SCIM provisioning, tenant isolation |

About 5,000 lines of Go for items 1 to 7. Every primitive is from the Go
standard library or `golang.org/x/crypto`, and nothing is implemented from
scratch. The review is of how they are composed.

**Out of scope:** the scanners (read-only, and they handle hostile input
under fuzzing), the web UI, the SDKs except as interoperability evidence,
and cloud KMS providers' own security.

## Questions we want answered

1. **KEM combiner.** The shared secret is
   `SHA3-256(label || ss_mlkem || ss_x25519 || eph_x25519 || pk_x25519)`.
   It follows X-Wing: the same inputs in the same order, including leaving
   out the ML-KEM ciphertext (relying on ML-KEM's ciphertext binding). It
   differs only in a Rewrap-specific label placed first instead of last.
   Does X-Wing's security argument carry over, so that it stays IND-CCA2
   secure if either component is broken? Is the P-256 variant equally sound? Should we switch to
   X-Wing or the IETF hybrid combiner once they are final?
2. **Key wrapping.** Each data key is wrapped with AES-256-GCM under a
   fresh KEM shared secret with a fixed zero nonce (`kemwrap.go`). Is
   "one key, one message" guaranteed on every path, including rewrap and
   multiple recipients?
3. **Header authentication.** The header MAC is keyed from the data key
   (`headerMAC`, `derive`). Can an attacker who is a legitimate recipient
   of one file forge a header that others accept? Can recipients be added,
   removed or reordered undetected?
4. **Chunked AEAD.** The nonce is an 11-byte counter plus a last-chunk
   flag. Are truncation, reordering and extension all detected? Is the
   chunk-size field safe against a hostile file (memory, overflow)?
5. **Rewrap without re-encryption.** `--header-only` keeps the data key.
   Is the documented risk (copies taken before the upgrade stay exposed)
   the only one?
6. **Migration safety.** Can any failure (crash, full disk, concurrent
   writer, permission change, symlink swap) leave a file lost or replaced
   by output that was not verified? Is the conditional replace free of
   time-of-check/time-of-use races?
7. **OpenPGP and age upgrades.** Can an upgrade silently drop a recipient,
   keep a classical recipient, or produce output that existing readers
   decrypt differently?
8. **Agent boundary.** Can a compromised server make an agent read, write
   or migrate outside its allowlist, downgrade to a classical policy, or
   leak database credentials?
9. **Audit chain.** Can an attacker with database access but not the
   sealing key rewrite history undetected?
10. **Access limited to some applications.** Can a person limited to some
    systems see or change anything outside them, through any route?
11. **SCIM and tenants.** Can a provisioning client grant more than its
    group mappings allow, or link a person to someone else's account? Can a
    request reach another tenant?

## Materials

- [Threat model](threat-model.md): assets, attackers, controls, known
  limitations, and the table of threats turned into tests.
- [RWP v1 specification](spec.md) (CC-BY-4.0) and test vectors in
  `spec/vectors/rwp-v1.json` and, for `P256MLKEM768` and `MLKEM1024`,
  `spec/vectors/rwp-v1-p256mlkem768-mlkem1024.json`, verified by
  `pkg/rwp/vectors_test.go`.
- Interoperability: the Python, TypeScript and Java SDKs implement RWP
  independently and are tested against the same vectors (`sdk/`).
- Fuzzing: Go fuzz targets for every parser, run daily
  (`.github/workflows/fuzz.yml`).
- Reproducible, signed releases with SLSA provenance
  ([verify a release](verify.md)).
- An internal adversarial review in 2026 led to the fixes listed under
  v0.2.0 in `CHANGELOG.md`, including re-key by default, the agent as the
  trust boundary, and the sealed audit head. It was not independent.
- A second internal review before v0.7.0, against this scope, found and
  fixed 23 issues: see the [pre-audit review](pre-audit-review.md) for each
  finding, its fix and its test, and what we accepted. It was not
  independent either.

## Getting started

```bash
git clone https://github.com/miteshpant/rewrap && cd rewrap
make test                                  # all tests, race detector
go test ./pkg/rwp ./pkg/kem ./pkg/migrate -v
go test ./pkg/rwp -run XXX -fuzz FuzzDecrypt -fuzztime 5m
```

Report findings privately through
[GitHub security advisories](https://github.com/miteshpant/rewrap/security/advisories/new)
(see [SECURITY.md](https://github.com/miteshpant/rewrap/blob/main/SECURITY.md)).
We will publish the report, our response, and a regression test for each
finding.
