# Licensing

Rewrap is open core. Each directory states its license; this file is the summary.

| Path | License | Why |
| --- | --- | --- |
| `spec/` | [CC-BY-4.0](./spec/LICENSE) | Anyone may implement the RWP format |
| `pkg/`, `cmd/rewrap/`, `sdk/`, everything not listed below | [Apache-2.0](./licenses/Apache-2.0.txt) | Libraries, SDKs and the CLI: use them anywhere, including closed-source products |
| `server/`, `agent/`, `cmd/rewrap-server/`, `cmd/rewrap-agent/` | [AGPL-3.0-only](./licenses/AGPL-3.0.txt) | Free to self-host and modify; offering a modified version as a network service requires sharing the changes |
| `ee/` (and the build-tagged `cmd/*/ee_*.go`, `cmd/rewrap-server/extensions_ee.go` hooks) | [Rewrap Enterprise License](./ee/LICENSE) | SSO, users and roles, compliance packs, audit export, HSM (source builds with cgo only), license tooling. Source-available: free for evaluation, development and testing; production use needs a subscription |

The root [LICENSE](./LICENSE) file is Apache-2.0 and applies unless a
directory contains its own `LICENSE` file.

## The enterprise server binary

`rewrap-server-ee` combines the AGPL-3.0 server with the Enterprise Software
in `ee/`. The AGPL-3.0 parts carry an
[additional permission under AGPL section 7](./licenses/AGPL-3.0-enterprise-permission.txt)
that allows this combination to be conveyed; the `ee/` code stays under the
Rewrap Enterprise License and the server code stays under the AGPL-3.0. The
open-source binaries (`rewrap`, `rewrap-server`, `rewrap-agent`) contain no
`ee/` code.

## Third-party code

Every binary and container image includes third-party Go modules under
permissive licenses (Apache-2.0, BSD, MIT, ISC, MPL-2.0 and public domain).
[THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md) lists them with their
license and NOTICE texts, and ships in every release archive and image. A
test fails when the dependencies change and the file is not regenerated, or
when a dependency's license is not one of these.

## Legal review

The Rewrap Enterprise License, the CLA and the AGPL additional permission
have not yet been reviewed by a lawyer.

Contributions are accepted under the [Contributor License Agreement](./CLA.md).
