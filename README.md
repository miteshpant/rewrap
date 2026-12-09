# Rewrap

**Find every quantum-vulnerable key, certificate, endpoint and encrypted file you own. Free, in five minutes.**

[![CI](https://github.com/miteshpant/rewrap/actions/workflows/ci.yml/badge.svg)](https://github.com/miteshpant/rewrap/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/miteshpant/rewrap.svg)](https://pkg.go.dev/github.com/miteshpant/rewrap)
[![License](https://img.shields.io/badge/license-FSL--1.1--ALv2-blue)](./LICENSING.md)
[![Open in GitHub Codespaces](https://img.shields.io/badge/demo-Open%20in%20Codespaces-black?logo=github)](https://codespaces.new/miteshpant/rewrap)

Data encrypted today with RSA or elliptic-curve keys can be copied now and
decrypted once a large quantum computer exists ("harvest now, decrypt
later"). Most organizations can't say where that cryptography is. Rewrap
finds it: in files and buckets, on TLS and SSH endpoints, in source code,
databases and cloud accounts. Each finding is rated by how long the data must
stay secret. Scanning is read-only: no keys needed, nothing decrypted, nothing
uploaded.

## Try it

```bash
curl -fsSL https://miteshpant.github.io/rewrap/install.sh | sh   # or: brew install miteshpant/tap/rewrap

rewrap scan ~/Documents -o report.html   # any folder, or s3://bucket/prefix
rewrap scan tls://example.com            # does this site negotiate post-quantum TLS?
```

The install script checks that the release was built and signed by this
project before installing it. No install at all:
`docker run --rm -v "$PWD:/data" ghcr.io/miteshpant/rewrap scan /data`.
Windows, Go and other options are in [Getting started](docs/getting-started.md).
No data to hand? `rewrap demo` creates a folder full of legacy crypto to scan,
and a [live sample report](https://miteshpant.github.io/rewrap/demo-report.html)
shows the result.

![Quantum Exposure Report](docs/assets/report.png)

## What it finds

| Where | What Rewrap reports |
| --- | --- |
| Files and S3 | OpenPGP, age, CMS/S-MIME, JWE, encrypted ZIP and `openssl enc` files; certificates; private keys, including unencrypted ones and keys pasted into config files; keystores; archives opened recursively |
| TLS and SSH endpoints | Whether post-quantum key exchange is supported and actually chosen; SSL 3.0, TLS 1.0/1.1, weak suites; weak SSH algorithms |
| Source code | Crypto API calls in 10 languages, with line numbers, as SARIF for code scanning |
| Cloud | KMS keys, certificates and TLS policies in AWS, Azure and Google Cloud (read-only) |
| Databases | Encrypted values, tokens and keys in SQLite, PostgreSQL and MySQL columns (sampled, read-only) |
| Binaries and images | Which cryptographic library and version is inside (`rewrap libs`) |

Results come as HTML, JSON, SARIF, CSV or a CycloneDX 1.6 cryptographic bill
of materials. A scan that can't read everything says so instead of reporting a
clean score. The complete list is in [Everything Rewrap does](docs/features.md).

> **Status: early, unaudited.** Scanning is read-only and safe to run
> anywhere. Migration rewrites data: the cryptography uses only Go
> standard-library primitives and every file is verified before it is
> replaced, but no independent audit has happened yet
> ([what it would cover](docs/audit.md)). Try migrations on copies first.
> See [SECURITY.md](./SECURITY.md).

## Then what?

**Upgrade what you found, in the formats you already use.** OpenPGP and age
files are upgraded in place to post-quantum OpenPGP and age, so existing
tools keep reading them. For data you encrypt yourselves, data keys can stay
in your KMS or HSM, or use hybrid X25519 + ML-KEM-768 keys. Every file is
verified before it replaces the original, and nothing locks you in.
[Migrating](docs/migrating.md)

**Plan the work.** Group findings into systems with owners and deadlines, get
priorities with reasons, and a one-page report for leadership.
[Migration planning](docs/planning.md)

**Run it for a team.** A server and agents for many hosts, with single
sign-on, compliance evidence (NIST, CNSA 2.0, PCI DSS, DORA) and a
tamper-evident audit log, all free. [Control plane](docs/control-plane.md)

**Gate it in CI.** A GitHub Action reports findings to code scanning and can
fail a build when critical findings appear. There is also a GitLab CI
template, pre-commit hooks, a Helm chart, and CBOM exchange with
Dependency-Track and CBOMkit. [CI integration](docs/ci.md) ·
[Integrations](docs/integrations.md)

## Why now

On December 2, 2026, ONCD, NSA and CISA issued a [joint statement](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities)
calling on industry and government to "expeditiously upgrade our digital
infrastructure", building on Executive Order 14412's push toward post-quantum
readiness. NIST plans to deprecate RSA and elliptic-curve cryptography after
2030. Rewrap covers the practical steps: inventory, prioritization, migration
and evidence of progress ([how it maps](docs/guidance.md)). Rewrap is
independent and not affiliated with any government agency.

## Quantum Readiness Index

A weekly public scorecard of which well-known sites (top 1,000 plus banks,
government, healthcare, communications, energy, cloud and security vendors)
can negotiate post-quantum TLS key exchange:
**https://miteshpant.github.io/rewrap/readiness/**. Built with `rewrap index`;
lists and opt-out in [index/](index/).

## Documentation

[Getting started](docs/getting-started.md) ·
[Everything Rewrap does](docs/features.md) ·
[Scanning](docs/scanning.md) ·
[Migrating](docs/migrating.md) ·
[Threat model](docs/threat-model.md) ·
[Verify a release](docs/verify.md) ·
[Roadmap](docs/roadmap.md) ·
[Full docs site](https://miteshpant.github.io/rewrap/)

## Support the project

Rewrap is free for everyone, every feature included. If it helps your
organization, please consider
**[sponsoring its development on GitHub](https://github.com/sponsors/miteshpant)**.
Sponsorship pays for maintenance, new scanners and an
[independent cryptographic audit](docs/audit.md). Rewrap is looking for
co-maintainers too: see [GOVERNANCE.md](GOVERNANCE.md).

**Commercial support.** Support contracts, help rolling out Rewrap,
post-quantum migration assessments, custom integrations and training are
available. [Open a commercial support request](https://github.com/miteshpant/rewrap/issues/new?template=commercial-support.yml)
(no confidential details in the public request) and the maintainer will
follow up privately. Security vulnerabilities go through
[private reporting](SECURITY.md), not issues.

## Licensing

Rewrap is free to use, every feature included. From v0.4.0 the code is
source-available under the **Functional Source License (FSL-1.1-ALv2)**: use,
modify and self-host it for any purpose, including in production at any
scale, except offering a competing commercial product or service. Each
release becomes **Apache-2.0** open source two years after it is published.
The SDKs (`sdk/`) are Apache-2.0 and the format specification is CC-BY-4.0.
v0.3.0 and earlier keep their original Apache-2.0 / AGPL-3.0 terms. See
[LICENSING.md](./LICENSING.md). Contributions need the [CLA](./CLA.md).
