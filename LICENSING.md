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
