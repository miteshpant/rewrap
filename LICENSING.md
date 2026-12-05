# Licensing

Rewrap is free and open source, every feature included. Each directory
states its license; this file is the summary.

| Path | License | Why |
| --- | --- | --- |
| `spec/` | [CC-BY-4.0](./spec/LICENSE) | Anyone may implement the RWP format |
| `pkg/`, `cmd/rewrap/`, `sdk/`, `ee/hsm/`, everything not listed below | [Apache-2.0](./licenses/Apache-2.0.txt) | Libraries, SDKs, the CLI and the HSM provider: use them anywhere, including in closed-source products |
| `server/`, `agent/`, `ee/` (except `ee/hsm/`), `cmd/rewrap-server/`, `cmd/rewrap-agent/` | [AGPL-3.0-only](./licenses/AGPL-3.0.txt) | The control plane, agent and team features (SSO, users and roles, compliance packs, planning, audit export): free to use, self-host and modify; offering a modified version as a network service requires sharing the changes |

The root [LICENSE](./LICENSE) file is Apache-2.0 and applies unless a
directory contains its own `LICENSE` file.

The agent and server are AGPL-3.0 but link Apache-2.0 libraries, which is
allowed in that direction. Apache-2.0 code never depends on AGPL-3.0 code.

## Third-party code

Every binary and container image includes third-party Go modules under
permissive licenses (Apache-2.0, BSD, MIT, ISC, MPL-2.0 and public domain).
[THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md) lists them with their
license and NOTICE texts, and ships in every release archive and image. A
test fails when the dependencies change and the file is not regenerated, or
when a dependency's license is not one of these.

## Contributions

Contributions are accepted under the [Contributor License Agreement](./CLA.md).
It keeps the project able to change licenses later (for example, to offer
the same code under other terms to organizations that cannot accept the
AGPL). Its text has not yet been reviewed by a lawyer.
