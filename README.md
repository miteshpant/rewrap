# Rewrap

**Find the encryption that will break. Upgrade it with one command.**

[![CI](https://github.com/miteshpant/rewrap/actions/workflows/ci.yml/badge.svg)](https://github.com/miteshpant/rewrap/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/miteshpant/rewrap.svg)](https://pkg.go.dev/github.com/miteshpant/rewrap)
[![License](https://img.shields.io/badge/license-Apache--2.0%20%2F%20AGPL--3.0-blue)](./LICENSING.md)
[![Open in GitHub Codespaces](https://img.shields.io/badge/demo-Open%20in%20Codespaces-black?logo=github)](https://codespaces.new/miteshpant/rewrap)

Rewrap is an open-source toolkit for moving stored data off cryptography that
quantum computers (and plain old age) will break:

- **Scan** folders and S3 buckets for encrypted files, keys and certificates,
  and get a shareable *Quantum Exposure Report*. Detection reads file headers
  only: no keys, nothing decrypted, nothing uploaded.
- **Upgrade** them. Rewrap's own format keeps the payload and the key wrapping
  separate, so moving to post-quantum crypto rewrites a small header and
  never re-encrypts the data. OpenPGP archives are imported with their key.
- **Encrypt by policy, not by algorithm.** Applications call
  `Encrypt(data, "pq-hybrid-25y")`; the algorithm behind the policy can change
  without a code change.

### Why now

On December 2, 2026, ONCD, NSA and CISA issued a [joint statement](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities)
noting that AI developers "have disclosed discoveries that impact the security
of some cryptography currently in use". It assesses that this does "not
present an immediate and widespread threat", and calls on industry and
government to "expeditiously upgrade our digital infrastructure", building on
Executive Order 14412's push toward post-quantum readiness. Rewrap covers the
practical steps: inventory, prioritization, migration to NIST post-quantum
algorithms, and evidence of progress ([how it maps](docs/guidance.md)). Rewrap is
independent and not affiliated with any government agency.

![Quantum Exposure Report](docs/assets/report.png)

> **Status: early, unaudited.** The cryptography uses only Go standard-library
> primitives (ML-KEM-768, X25519, AES-256-GCM, SHA-3, HKDF), but neither the
> format nor the code has had an external audit yet. Do not use it as the only
> copy of data you cannot lose. See [SECURITY.md](./SECURITY.md).

## Try it in 60 seconds

```bash
go install github.com/miteshpant/rewrap/cmd/rewrap@latest
```

```bash
rewrap demo                                # sample data full of legacy crypto
rewrap scan rewrap-demo/data -o report.html
rewrap migrate rewrap-demo/data --keyring rewrap-demo/keys/keyring.json \
  --pgp-key rewrap-demo/keys/pgp-private.asc --yes
rewrap scan rewrap-demo/data               # the score goes up
```

No Go? Download a binary from [Releases](https://github.com/miteshpant/rewrap/releases),
run it with Docker (`docker run --rm -v "$PWD:/data" ghcr.io/miteshpant/rewrap scan /data`),
or click **Open in Codespaces** above for a ready-made environment with the
demo already generated.

A live sample report is published at
**https://miteshpant.github.io/rewrap/demo-report.html**.

## What Rewrap detects

| Format | What it reports | Automatic upgrade |
| --- | --- | --- |
| RWP (Rewrap) | Policy, recipient algorithms, key IDs | Re-encryption with a fresh data key (or header-only rewrap) |
| OpenPGP messages (binary and armored) | RSA / ECDH / ElGamal / ML-KEM recipients, symmetric ciphers, missing integrity protection | **In place to post-quantum OpenPGP** (`--policy openpgp-pq`), or import to RWP |
| OpenPGP keys | Algorithm and size, unencrypted secret keys | Manual (rotate) |
| age | X25519, ssh-rsa, ssh-ed25519, ML-KEM-768 hybrid, scrypt recipients | **In place to post-quantum age** (`--policy age-pq`) |
| JWE (compact and JSON) | Key management (`RSA1_5`, `RSA-OAEP`, `ECDH-ES`, `A*KW`, `dir`) and content encryption | Manual |
| X.509 certificates (PEM, DER) | Key algorithm and size, SHA-1/MD5 signatures, expiry | Manual (reissue) |
| Private keys (PKCS#1, PKCS#8, SEC1, legacy PEM encryption) | Algorithm, size, **unencrypted keys at rest** | Manual (rotate) |
| OpenSSH private keys | Key type, cipher, unencrypted keys | Manual |
| CMS / S-MIME enveloped data | Key transport (RSA, RSA-OAEP, ECDH, ML-KEM) and content ciphers (3DES, RC2, AES-CBC/GCM) | Planned |
| PKCS#12, JKS, JCEKS keystores | Legacy key protection (3DES, RC2, RC4, SHA-1) | Manual |
| Encrypted ZIP | ZipCrypto vs WinZip AES | Planned |
| `openssl enc` output | Password-based, weak legacy key derivation | Planned |
| OpenPGP / CMS signatures, RWS signatures | Signature algorithm; classical ones get re-anchoring advice | `rewrap sign --anchor` |
| Source code (Go, Python, Java/Kotlin, JS/TS, C/C++, C#, Rust, PHP, Ruby, Swift) | Crypto API calls with line numbers, private keys hardcoded in source | Manual |
| Databases (SQLite, PostgreSQL, MySQL) | Any of the above stored in text/binary columns, including base64-wrapped values | n/a (read-only) |
| TLS endpoints | Post-quantum key exchange support, TLS 1.0/1.1, cipher suites, certificate | Server configuration |
| SSH endpoints | ML-KEM / sntrup key exchange, weak kex, host keys and ciphers | Server configuration |
| S3 objects | Server-side encryption mode and KMS key, alongside content | n/a |

## What is actually at risk

Not everything encrypted is quantum-vulnerable, and a tool that says so
loses the trust of anyone who knows the field.

| At risk (Rewrap's target) | Mostly fine |
| --- | --- |
| Data whose key is wrapped or exchanged with **RSA or elliptic curves**: PGP, S/MIME, JWE, age, client-side encryption | **AES-256** at rest (for example S3 SSE-KMS) |
| Long-lived **signatures**: certificates, code signing, documents | SHA-256 / SHA-3 hashes |
| Legacy symmetric crypto: 3DES, RC2/RC4, ZipCrypto, ECB, unauthenticated CBC | |
| **Unencrypted private keys** lying on disks and in buckets | |

Risk is scored per finding (`none` to `critical`) and raised to `critical`
for quantum-vulnerable protection of data that must stay secret for 10 years
or more (`--secrecy-years`): those are the *harvest now, decrypt later*
targets.

## How the upgrade works

```mermaid
flowchart LR
    subgraph RWP file
      H[Header: policy, recipients<br/>DEK wrapped per key] --> M[Header MAC]
      M --> P[Payload: AES-256-GCM chunks<br/>keyed by the DEK]
    end
    P -. migrate: decrypt, re-encrypt .-> N[New file: fresh DEK<br/>wrapped with X25519 + ML-KEM-768]
```

Every file has its own random data key (DEK). The payload is encrypted with
it; the header carries the DEK wrapped for each recipient key. To upgrade,
Rewrap decrypts the file with the old key and re-encrypts it with a **fresh
data key** wrapped for the post-quantum key. Each upgraded file is verified
by decrypting it and comparing the plaintext hash before it replaces the
original. Full specification: [spec/RWP-v1.md](./spec/RWP-v1.md).

Why a fresh key: an attacker who recorded the old file can decrypt it once
the old key is broken, and if the upgrade kept the same data key, the new
file with it. `--header-only` rewrites only the header (much faster, payload
copied byte for byte) for data where no older copies can exist; see
[Migrating](docs/migrating.md#old-copies-and-harvest-now-decrypt-later).

The default recipient type, `X25519MLKEM768`, combines X25519 with ML-KEM-768
(FIPS 203) so the data stays safe if either algorithm holds.

## See it work

All screenshots show real command output on sample data.

**Upgrade the lock, keep the box.** RSA-encrypted OpenPGP archives become
post-quantum OpenPGP in place, same names and format, each file verified
before it replaces the original ([guide](docs/migrating.md)). age files work
the same way.

![Upgrading OpenPGP archives in place](docs/assets/cli-openpgp-upgrade.png)

**The cryptography you don't own.** Libraries inside binaries, jars and
container images, with what each version can do and the evidence
([guide](docs/supply-chain.md)).

![Finding cryptographic libraries](docs/assets/cli-libs.png)

**Turn it on without breaking things.** Test that a network path carries the
larger post-quantum handshake before switching, then get the exact
configuration ([guide](docs/rollout.md)).

![Testing network paths and getting configuration](docs/assets/cli-pqcheck.png)

**Catch the mistakes AI will find first.** Crypto misuse in Go, with SARIF,
suppressions and safe automatic fixes ([rules and benchmark](docs/misuse.md)).

![Finding and fixing crypto misuse](docs/assets/cli-misuse.png)

## Use it from Go

```go
import (
    "github.com/miteshpant/rewrap"
    "github.com/miteshpant/rewrap/pkg/keyring"
    "github.com/miteshpant/rewrap/pkg/policy"
)

kr, _ := keyring.Open(keyring.DefaultPath())
c := rewrap.New(kr, policy.Builtin())

ct, err := c.Encrypt(record, "pq-hybrid-25y") // name a policy, not an algorithm
pt, err := c.Decrypt(ct)
newer, err := c.Rewrap(ct, "pq-hybrid")       // upgrade without touching the payload
ok, why, err := c.Compliant(ct, "pq-hybrid")  // header-only check, no key needed
```

Streaming variants (`EncryptStream`, `DecryptStream`, `RewrapStream`) work on
files of any size in constant memory. A KMS can be plugged in with
`c.Register("kms:aws", provider)`.

## CLI

| Command | What it does |
| --- | --- |
| `rewrap scan <path\|s3://bucket/prefix>` | Inventory and score. `-o report.html`, `--format json\|sarif\|csv\|cyclonedx`, `--secrecy-years`, `--fail-on high` (exit 3, for CI) |
| `rewrap scan tls://host[:port] ssh://host` | Endpoint inventory: post-quantum key exchange, legacy TLS (SSL 3.0, TLS 1.0, 1.1) and weak suites, weak SSH (`--targets file` for many) |
| `rewrap scan sqlite://… postgres://… mysql://…` | Sample database columns for encrypted values, tokens and keys (read-only) |
| `rewrap sign [--anchor old.sig] <file>` / `rewrap verify <file.rws>` | Hybrid Ed25519 + ML-DSA-65 signatures; re-anchor classical signatures |
| `rewrap plan <location>` | What `migrate` would do |
| `rewrap migrate <location>` | Upgrade to `--policy`; `--pgp-key` to import OpenPGP, `--journal` to resume, `--replace-original` |
| `rewrap encrypt` / `decrypt` | Files or stdin/stdout |
| `rewrap inspect <file>` | Show an RWP header (no key needed) |
| `rewrap keygen` / `keys` / `policies` | Manage the local keyring and list policies |
| `rewrap report <scan.json>` | Convert a saved scan |
| `rewrap libs <dir or image.tar>` | Cryptographic libraries in binaries, jars and container images ([guide](docs/supply-chain.md)) |
| `rewrap import-cbom --vendor V <cbom.json>` | Import a supplier's CycloneDX CBOM |
| `rewrap pqcheck tls://host` | Test that the network path tolerates a post-quantum handshake ([rollout](docs/rollout.md)) |
| `rewrap remediate [platform]` | Configuration to enable X25519MLKEM768 |
| `rewrap aws --region R` | Read-only AWS inventory: KMS keys, certificates, load balancer (ALB, NLB, Classic), API Gateway and CloudFront TLS settings |
| `rewrap azure --subscription S` / `rewrap gcp --project P` | Read-only Azure (Key Vault, Application Gateway) and Google Cloud (Cloud KMS, load balancer SSL policies, certificates) inventory |
| `rewrap misuse <dir> [--fix]` | Crypto misuse in Go code, with SARIF and safe autofixes ([benchmark](docs/misuse.md)) |
| `rewrap board --config plan.json <scan.json>...` | Prioritized migration plan: board report, CSV work list or JSON ([planning](docs/planning.md)) |
| `rewrap demo [dir]` | Generate sample data |

S3 uses the standard AWS credential chain. Set `REWRAP_S3_ENDPOINT` for MinIO
or other S3-compatible stores.

## Control plane

![Control plane](docs/assets/control-plane.png)

`rewrap-server` gives a team one view of every source's exposure, runs scans
and migrations through agents, and manages policies centrally. Agents run next
to the data with their own keys or KMS access and report only metadata; each
agent only touches the locations in its own config and only migrates when
allowed locally. See [docs/control-plane.md](docs/control-plane.md).

```bash
REWRAP_ADMIN_TOKEN=change-me rewrap-server --addr :8080 --db rewrap.db
REWRAP_AGENT_TOKEN=rwa_... rewrap-agent --config agent.json
```

### From findings to a plan

The **Plan** page groups findings into systems with owners and
target dates, ranks them with a score that explains itself, tracks accepted
risks and suppliers, and updates as scans and migrations run
([guide](docs/planning.md)). The same plan is available from the open-source
CLI with `rewrap board`.

![Migration plan](docs/assets/plan.png)

One click produces a self-contained, printable report for leadership:

![Board report](docs/assets/board-report.png)

## SDKs

Go, [Python](sdk/python), [TypeScript](sdk/typescript) and [Java](sdk/java)
read and write the same files and keyrings; CI checks each against shared test vectors and
against the Go CLI in both directions. KMS providers (Vault, AWS, GCP, Azure)
plug in with `--kms-config` (see [docs/kms.md](docs/kms.md)).

## Use it in CI (GitHub Action)

```yaml
name: Crypto inventory
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # code scanning upload
  pull-requests: write     # summary comment (optional)
jobs:
  rewrap:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      # Pin the commit of a release (v0.2.0 or later; v0.1.0 has no Action)
      - uses: miteshpant/rewrap@<release commit SHA>
        with:
          version: v0.2.0        # the release that commit belongs to
          fail-on: critical      # optional gate
          comment: true          # optional PR comment
```

Findings appear in **Security → Code scanning** (with line numbers for source
code), in the job summary, and optionally as a pull request comment. Outputs:
`score`, `findings`, `quantum-vulnerable`, `sarif-file`, `report-file`.

## Quantum Readiness Index

A weekly public scorecard of which well-known sites (top 1,000 plus banks,
government, healthcare, communications, energy, cloud and security vendors) can negotiate
post-quantum TLS key exchange:
**https://miteshpant.github.io/rewrap/readiness/**. Built with
`rewrap index`; lists and opt-out in [index/](index/).

## Feature status

| Area | Status |
| --- | --- |
| RWP format, hybrid X25519 + ML-KEM-768, streaming, verified re-encryption (header-only rewrap optional) | Done |
| Go SDK: encrypt/decrypt/rewrap by policy, pluggable KMS providers | Done |
| Local keyring with rotation, public-key import/export | Done |
| Scanner: 17 file formats, filesystem and S3, HTML/JSON/SARIF/CSV/CycloneDX reports | Done |
| Migration: verified rewrap and OpenPGP import, dry run, resumable journal | Done |
| Standards-first migration: OpenPGP and age files upgraded in place to post-quantum OpenPGP / age (`rewrap pgp keygen`, `rewrap age keygen`, `openpgp-pq` / `age-pq` policies, `--keep-original`) | Done (roadmap phase 1.1, 1.2) |
| Migration planning: systems, owners, target dates, explained priority scores, exceptions with approver and expiry, board report, CSV work list (`rewrap board`; Plan page in the control plane) | Done (roadmap phase 2) |
| Trust: SLSA provenance, SBOM, Sigstore-signed releases and images, reproducible builds checked in CI, daily fuzzing of the file and protocol parsers, published [threat model](docs/threat-model.md) (`rewrap version --verify`) | Done (roadmap phase 3; external audit not yet done) |
| Supply chain: cryptographic libraries in binaries, jars and container images (`rewrap libs`), [capability matrix](docs/capabilities.md), supplier CBOM import, vendor register with a [questionnaire](docs/vendor-questionnaire.md) | Done (roadmap phase 4) |
| Safe rollout: network path test for large post-quantum handshakes (`rewrap pqcheck`), configuration for nginx, Apache, HAProxy, Caddy, Envoy, Go, ingress-nginx, AWS and CDNs (`rewrap remediate`), read-only cloud inventory of KMS keys, certificates and TLS endpoints in AWS, Azure and Google Cloud (`rewrap aws`, `rewrap azure`, `rewrap gcp`) | Done (roadmap phase 5) |
| Crypto misuse detection for Go: static nonces and IVs, math/rand secrets, disabled TLS verification, hardcoded keys, weak KDFs, ECB; SARIF, suppressions, safe autofixes, [published benchmark](docs/misuse.md) (`rewrap misuse`) | Done (roadmap phase 6; Go only) |
| Control plane: server, web UI, agents with local allowlists, central policies, hash-chained audit log | Done |
| KMS backends: Vault/OpenBao Transit, AWS KMS, Google Cloud KMS, Azure Key Vault | Done |
| Python, TypeScript and Java SDKs, interoperable with Go (shared vectors + CLI round trips in CI) | Done (not yet published to package registries) |
| CycloneDX 1.6 CBOM export (`--format cyclonedx`) | Done |
| Team features (`ee/`, free): OIDC SSO, users and roles, personal API tokens, compliance packs (NIST PQC, CNSA 2.0, PCI DSS 4.0, DORA), org-wide CBOM, audit export and SIEM forwarding, PKCS#11 HSM provider (build from source with cgo; not in the prebuilt binaries), air-gapped bundle | Done |
| TLS and SSH endpoint inventory (post-quantum key exchange, legacy TLS, weak SSH algorithms) | Done |
| Source code scanner (Go, Python, Java/Kotlin, JS/TS, C/C++, C#, Rust, PHP, Ruby, Swift; hardcoded keys) with SARIF line numbers | Done |
| Database scanner (SQLite, PostgreSQL, MySQL; read-only sampling) | Done |
| Hybrid Ed25519 + ML-DSA-65 signatures with re-anchoring of classical signatures | Done |
| Java SDK (Bouncy Castle), interoperable with Go/Python/TypeScript | Done |
| FIPS 140-3 build on the Go Cryptographic Module; `pq-fips` (P-256 + ML-KEM-768) and `cnsa2` (ML-KEM-1024) policies | Done (`fips140=on`; strict `fips140=only` needs a format revision, see [docs/fips.md](docs/fips.md)) |
| External cryptographic audit | Not started |

## Roadmap

Six phases, from standards-first migration to AI-era misuse detection: see
[docs/roadmap.md](docs/roadmap.md).

## Support the project

Rewrap is free for everyone, every feature included. If it helps your
organization, please consider
**[sponsoring its development on GitHub](https://github.com/sponsors/miteshpant)**.
Sponsorship pays for maintenance, new scanners and an independent
cryptographic audit.

**Commercial support.** Support contracts, help rolling out Rewrap,
post-quantum migration assessments, custom integrations and training are
available. [Open a commercial support request](https://github.com/miteshpant/rewrap/issues/new?template=commercial-support.yml)
(no confidential details in the public request) and the maintainer will
follow up privately. Security vulnerabilities go through
[private reporting](SECURITY.md), not issues.

## Licensing

Rewrap is free and open source, every feature included. Libraries, SDKs,
the CLI and the HSM provider are **Apache-2.0**; the server, agent and team
features (`server/`, `agent/`, `ee/`) are **AGPL-3.0**: free to use and
self-host, and anyone who offers a modified version as a network service
must share their changes. The format specification is CC-BY-4.0. See
[LICENSING.md](./LICENSING.md). Contributions need the [CLA](./CLA.md).
