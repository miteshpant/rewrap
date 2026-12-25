# Everything Rewrap does

The full reference: every format and source Rewrap detects, every command, and the status of each feature. To start, see [Getting started](getting-started.md).

## What Rewrap detects

| Format | What it reports | Automatic upgrade |
| --- | --- | --- |
| RWP (Rewrap) | Policy, recipient algorithms, key IDs | Re-encryption with a fresh data key (or header-only rewrap) |
| OpenPGP messages (binary and armored) | RSA / ECDH / ElGamal / ML-KEM recipients, symmetric ciphers, missing integrity protection | **In place to post-quantum OpenPGP** (`--policy openpgp-pq`), or import to RWP |
| OpenPGP keys | Algorithm and size, unencrypted secret keys | Manual (rotate) |
| age | X25519, ssh-rsa, ssh-ed25519, ML-KEM-768 hybrid, scrypt recipients | **In place to post-quantum age** (`--policy age-pq`) |
| JWE (compact and JSON) | Key management (`RSA1_5`, `RSA-OAEP`, `ECDH-ES`, `A*KW`, `dir`) and content encryption | Manual |
| X.509 certificates (PEM, DER) | Key algorithm and size, SHA-1/MD5 signatures, expiry | **Reissued** over ACME, into AWS Certificate Manager, or through cert-manager (`rewrap cert`, [guide](certificates.md)) |
| Private keys (PKCS#1, PKCS#8, SEC1, legacy PEM encryption) | Algorithm, size, **unencrypted keys at rest** | Manual (rotate) |
| OpenSSH private keys | Key type, cipher, unencrypted keys | Manual |
| CMS / S-MIME enveloped data | Key transport (RSA, RSA-OAEP, ECDH, ML-KEM) and content ciphers (3DES, RC2, AES-CBC/GCM) | **In place to ML-KEM recipients** (`--policy cms-pq`, RFC 9629; opens in OpenSSL 3.6+) |
| PKCS#12, JKS, JCEKS keystores | Legacy key protection (3DES, RC2, RC4, SHA-1) | Manual |
| Encrypted ZIP | ZipCrypto vs WinZip AES-128/256 | **Re-encrypted with AES-256** (`--policy zip-aes256`; opens in 7-Zip, WinZip) |
| `openssl enc` output | Password-based, weak legacy key derivation | Planned |
| OpenPGP / CMS signatures, RWS signatures | Signature algorithm; classical ones get re-anchoring advice | `rewrap sign --anchor` |
| Source code (Go, Python, Java/Kotlin, JS/TS, C/C++, C#, Rust, PHP, Ruby, Swift) | Crypto API calls with line numbers, private keys hardcoded in source | Manual |
| Databases (SQLite, PostgreSQL, MySQL) | Any of the above stored in text/binary columns, including base64-wrapped values | n/a (read-only) |
| TLS endpoints | Post-quantum key exchange support, TLS 1.0/1.1, cipher suites, certificate | Server configuration |
| Database connections (PostgreSQL, MySQL, MariaDB) | Whether TLS is offered; versions, suites, post-quantum key exchange and certificate (`tls+postgres://`, `tls+mysql://`, and next to every database column scan) | Server configuration |
| SSH endpoints | ML-KEM / sntrup key exchange, weak kex, host keys and ciphers | Server configuration |
| S3 objects | Server-side encryption mode and KMS key, alongside content | n/a |
| Network logs (Zeek, firewall TLS logs) | What real traffic negotiates per endpoint: post-quantum share, groups, versions, clients still classical ([guide](traffic.md)) | n/a (passive) |
| Windows certificate stores, AD CS templates | Key algorithm and size, where the private key lives and whether it is exportable; template algorithm, key size, validity, ESC1 pattern ([guide](windows.md)) | n/a (read-only) |
| Kubernetes clusters | Secrets, Ingress TLS, cert-manager Certificates, Istio mutual TLS policy ([guide](kubernetes.md)) | n/a (read-only) |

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

## CLI

| Command | What it does |
| --- | --- |
| `rewrap scan <path\|s3://bucket/prefix>` | Inventory and score. `-o report.html`, `--format json\|sarif\|csv\|cyclonedx`, `--secrecy-years`, `--fail-on high` (exit 3, for CI) |
| `rewrap scan tls://host[:port] ssh://host` | Endpoint inventory: post-quantum key exchange, legacy TLS (SSL 3.0, TLS 1.0, 1.1) and weak suites, weak SSH (`--targets file` for many) |
| `rewrap scan sqlite://… postgres://… mysql://…` | Sample database columns for encrypted values, tokens and keys (read-only), and check the connection's TLS |
| `rewrap scan tls+postgres://host tls+mysql://host` | TLS of database servers, without credentials |
| `rewrap scan tls+smtp://host tls+imap://host tls+pop3://host tls+ldap://host` | STARTTLS on mail and directory servers, without credentials ([details](scanning.md#network-endpoints)) |
| `rewrap k8s [--context C] [--namespace N]` | Read-only scan of a Kubernetes cluster ([guide](kubernetes.md)) |
| `rewrap cert renew \| acm-request \| k8s-renew` | Reissue certificates with a new key ([guide](certificates.md)) |
| `rewrap windows [--store S] [--templates f.ldf] [--ad]` | Windows certificate stores and AD CS templates ([guide](windows.md)) |
| `rewrap traffic <logs>` | Passive discovery from Zeek ssl/ssh/x509 logs and firewall TLS logs ([guide](traffic.md)) |
| `rewrap sign [--anchor old.sig] <file>` / `rewrap verify <file.rws>` | Hybrid Ed25519 + ML-DSA-65 signatures; re-anchor classical signatures. `verify` trusts signers in the keyring or named with `--signer`; the key embedded in a signature alone (`--embedded-key`) does not authenticate anyone ([why](threat-model.md#signatures)) |
| `rewrap plan <location>` | What `migrate` would do |
| `rewrap migrate <location>` | Upgrade to `--policy`; `--pgp-key` to import OpenPGP, `--journal` to resume, `--replace-original` |
| `rewrap encrypt` / `decrypt` | Files or stdin/stdout |
| `rewrap inspect <file>` | Show an RWP header (no key needed) |
| `rewrap keygen` / `keys` / `policies` | Manage the local keyring and list policies. `keys export <key ID>` writes a public key to share; `keys import <file>` adds someone else's (its key ID must match the key) |
| `rewrap report <scan.json>` | Convert a saved scan |
| `rewrap libs <dir or image.tar>` | Cryptographic libraries in binaries, jars and container images ([guide](supply-chain.md)) |
| `rewrap import-cbom --vendor V <cbom.json>` | Import a supplier's CycloneDX CBOM |
| `rewrap pqcheck tls://host` | Test that the network path tolerates a post-quantum handshake ([rollout](rollout.md)) |
| `rewrap remediate [platform]` | Configuration to enable X25519MLKEM768 |
| `rewrap aws --region R` | Read-only AWS inventory: KMS keys, certificates, load balancer (ALB, NLB, Classic), API Gateway and CloudFront TLS settings |
| `rewrap azure --subscription S` / `rewrap gcp --project P` | Read-only Azure (Key Vault, Application Gateway) and Google Cloud (Cloud KMS, load balancer SSL policies, certificates) inventory |
| `rewrap misuse <dir> [--fix]` | Crypto misuse in Go code, with SARIF and safe autofixes ([benchmark](misuse.md)) |
| `rewrap board --config plan.json <scan.json>...` | Prioritized migration plan: board report, CSV work list or JSON ([planning](planning.md)) |
| `rewrap drill --scenario quantum <scan.json>...` | Crypto-agility drill: what would have to change if an algorithm, CA or library broke, who owns it, in what order and how long; agility score and critical path ([drill](drill.md)) |
| `rewrap rehearsal --staging PATH <scan.json>...` | The drill for real, in staging: post-quantum-only handshakes to staging endpoints, staging data migrated in a sandbox and verified; nothing in use changes ([drill](drill.md#rehearsal-the-drill-for-real-in-staging)) |
| `rewrap demo [dir]` | Generate sample data |

S3 uses the standard AWS credential chain. Set `REWRAP_S3_ENDPOINT` for MinIO
or other S3-compatible stores.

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

## See it work

All screenshots show real command output on sample data.

**Upgrade the lock, keep the box.** RSA-encrypted OpenPGP archives become
post-quantum OpenPGP in place, same names and format, each file verified
before it replaces the original ([guide](migrating.md)). age files work
the same way.

![Upgrading OpenPGP archives in place](assets/cli-openpgp-upgrade.png)

**The cryptography you don't own.** Libraries inside binaries, jars and
container images, with what each version can do and the evidence
([guide](supply-chain.md)).

![Finding cryptographic libraries](assets/cli-libs.png)

**Turn it on without breaking things.** Test that a network path carries the
larger post-quantum handshake before switching, then get the exact
configuration ([guide](rollout.md)).

![Testing network paths and getting configuration](assets/cli-pqcheck.png)

**Catch the mistakes AI will find first.** Crypto misuse in Go, with SARIF,
suppressions and safe automatic fixes ([rules and benchmark](misuse.md)).

![Finding and fixing crypto misuse](assets/cli-misuse.png)

## Feature status

| Area | Status |
| --- | --- |
| RWP format, hybrid X25519 + ML-KEM-768, streaming, verified re-encryption (header-only rewrap optional) | Done |
| Go SDK: encrypt/decrypt/rewrap by policy, pluggable KMS providers | Done |
| Local keyring with rotation, public-key import/export | Done |
| Scanner: 17 file formats, filesystem and S3, HTML/JSON/SARIF/CSV/CycloneDX reports | Done |
| Migration: verified rewrap and OpenPGP import, dry run, resumable journal | Done |
| Standards-first migration: OpenPGP and age files upgraded in place to post-quantum OpenPGP / age (`rewrap pgp keygen`, `rewrap age keygen`, `openpgp-pq` / `age-pq` policies, `--keep-original`) | Done ([v0 roadmap](roadmap-v0.md) phase 1.1, 1.2) |
| Migration planning: systems, owners, target dates, explained priority scores, exceptions with approver and expiry, board report, CSV work list (`rewrap board`; Plan page in the control plane) | Done ([v0 roadmap](roadmap-v0.md) phase 2) |
| Trust: SLSA provenance, SBOM, Sigstore-signed releases and images, reproducible builds checked in CI, daily fuzzing of the file and protocol parsers, published [threat model](threat-model.md) (`rewrap version --verify`) | Done ([v0 roadmap](roadmap-v0.md) phase 3; external audit not yet done) |
| Supply chain: cryptographic libraries in binaries, jars and container images (`rewrap libs`), [capability matrix](capabilities.md), supplier CBOM import, vendor register with a [questionnaire](vendor-questionnaire.md) | Done ([v0 roadmap](roadmap-v0.md) phase 4) |
| Safe rollout: network path test for large post-quantum handshakes (`rewrap pqcheck`), configuration for nginx, Apache, HAProxy, Caddy, Envoy, Go, ingress-nginx, AWS and CDNs (`rewrap remediate`), read-only cloud inventory of KMS keys, certificates and TLS endpoints in AWS, Azure and Google Cloud (`rewrap aws`, `rewrap azure`, `rewrap gcp`) | Done ([v0 roadmap](roadmap-v0.md) phase 5) |
| Crypto misuse detection for Go: static nonces and IVs, math/rand secrets, disabled TLS verification, hardcoded keys, weak KDFs, ECB; SARIF, suppressions, safe autofixes, [published benchmark](misuse.md) (`rewrap misuse`) | Done ([v0 roadmap](roadmap-v0.md) phase 6; Go only) |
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
| FIPS 140-3 build on the Go Cryptographic Module; `pq-fips` (P-256 + ML-KEM-768) and `cnsa2` (ML-KEM-1024) policies | Done (`fips140=on`; strict `fips140=only` needs a format revision, see [docs/fips.md](fips.md)) |
| External cryptographic audit | Not started |
