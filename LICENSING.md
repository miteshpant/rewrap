# Licensing

Rewrap is open core. Each directory states its license; this file is the summary.

| Path | License | Why |
| --- | --- | --- |
| `spec/` | [CC-BY-4.0](https://creativecommons.org/licenses/by/4.0/) | Anyone may implement the RWP format |
| `pkg/`, `cmd/rewrap/`, `sdk/`, everything not listed below | [Apache-2.0](./licenses/Apache-2.0.txt) | Libraries, SDKs and the CLI: use them anywhere, including closed-source products |
| `server/`, `agent/`, `cmd/rewrap-server/`, `cmd/rewrap-agent/` | [AGPL-3.0-only](./licenses/AGPL-3.0.txt) | Free to self-host and modify; offering a modified version as a network service requires sharing the changes |
| `ee/` (and the build-tagged `cmd/*/ee_*.go`, `cmd/rewrap-server/extensions_ee.go` hooks) | [Rewrap Enterprise License](./ee/LICENSE) | SSO, users and roles, compliance packs, audit export, HSM, license tooling. Source-available: free for evaluation, development and testing; production use needs a subscription |

The root [LICENSE](./LICENSE) file is Apache-2.0 and applies unless a
directory contains its own `LICENSE` file.

Contributions are accepted under the [Contributor License Agreement](./CLA.md).
