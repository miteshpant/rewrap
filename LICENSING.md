# Licensing

Rewrap is free to use, every feature included. From v0.4.0 its code is
**source-available** under the
[Functional Source License, Version 1.1, ALv2 Future License](./LICENSE)
(FSL-1.1-ALv2), and each release becomes Apache-2.0 open source two years
after it is published.

| Path | License | In short |
| --- | --- | --- |
| Everything not listed below: the CLI, scanner, libraries, server, agent and team features | [FSL-1.1-ALv2](./LICENSE) | Use, modify and self-host it for any purpose except a competing commercial product or service. Becomes Apache-2.0 two years after each release. |
| `sdk/` (Python, TypeScript and Java SDKs) | [Apache-2.0](./sdk/LICENSE) | Use them anywhere, including in closed-source and commercial products, so any software can read and write the RWP format |
| `spec/` | [CC-BY-4.0](./spec/LICENSE) | Anyone may implement the RWP format |

## What FSL allows

FSL is written to be read; [LICENSE](./LICENSE) is the authority. In short:

**You may**, at no cost:

- use Rewrap inside your organization, at any scale, including in
  production, to inventory and migrate your own cryptography;
- modify it, and run your modified version internally;
- use it to deliver consulting or other professional services to a client
  who uses Rewrap under these terms;
- use it for non-commercial education and research.

**You may not** make Rewrap, or a modified or derived version of it,
available to others in a commercial product or service that substitutes for
Rewrap or offers the same or substantially similar functionality. For
example: selling it, embedding it in a commercial cryptographic inventory or
migration product, or offering it as a hosted service.

If you want to do that, ask for a commercial license through a
[commercial support request](https://github.com/miteshpant/rewrap/issues/new?template=commercial-support.yml).

**Two years after each release**, that release is also available under the
Apache License 2.0, with no restriction on competing use.

## Common questions

These answers are a plain reading of FSL; [LICENSE](./LICENSE) decides,
and this page is not legal advice. When a case is not clearly covered,
ask before you build on it.

**We are a managed service provider (MSP or MSSP). May we run Rewrap for
our clients?** FSL allows professional services to a client who is
itself using Rewrap under these terms: for example, running Rewrap in the
client's environment, for that client, and handing over its results. What
needs a commercial license is offering Rewrap itself, or something built
from it, as your own commercial product or service: for example a hosted
"quantum readiness scanner" that clients sign up for. Between the two is
a judgement call; ask. [Tenants for service
providers](docs/msp.md) describes running one server for several
clients.

**We are a consultancy. May we use Rewrap on engagements?** Yes: scanning
a client's estate, writing their migration plan and running the
migration with Rewrap are professional services. Leave the client able to
keep using it under the same terms.

**We build a security product (OEM). May we embed Rewrap?** Not the
FSL-licensed code, if the product offers cryptographic inventory or
migration: that is the competing use FSL excludes. The SDKs under `sdk/`
(Apache-2.0) and the RWP format specification (CC-BY-4.0) can go in any
product. You can also run Rewrap beside your product and read its JSON,
SARIF or CycloneDX output; integrating with its output is not embedding
it. For anything else, ask for a commercial license.

**May we change Rewrap and keep our changes private?** Yes, for your own
use. If you give the changed version to others, it stays under FSL.

**What happens after two years?** Each release becomes available under
Apache-2.0 two years after it is published, without the competing-use
restriction. Later releases keep their own two-year clock.

## Earlier releases

v0.1.0, v0.2.0 and v0.3.0 were published under Apache-2.0 (libraries, CLI,
SDKs) and AGPL-3.0-only (server, agent and team features). Those releases
keep those licenses permanently; the change applies from v0.4.0.

## Third-party code

Every binary and container image includes third-party Go modules under
permissive licenses (Apache-2.0, BSD, MIT, ISC, MPL-2.0 and public domain).
[THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md) lists them with their
license and NOTICE texts, and ships in every release archive and image. A
test fails when the dependencies change and the file is not regenerated, or
when a dependency's license is not one of these.

## Contributions

Contributions are accepted under the [Contributor License Agreement](./CLA.md),
which lets the project offer the code under these and other licenses,
including commercial licenses. Its text has not yet been reviewed by a lawyer.
