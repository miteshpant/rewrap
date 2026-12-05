# Maintainers

| Name | GitHub | Areas | Since |
| --- | --- | --- | --- |
| Mitesh Pant | [@miteshpant](https://github.com/miteshpant) | Everything (lead) | 2026 |

**We are looking for co-maintainers.** Rewrap has one maintainer today,
which is a risk for anyone who depends on it. See
[GOVERNANCE.md](GOVERNANCE.md) for how people become maintainers and what
they can do. If you use Rewrap at work and want to help, open an issue or
contact the maintainer.

## What maintainers do

- Review and merge pull requests in their areas; at least one maintainer
  other than the author approves each change once there are two.
- Triage issues and security reports (see [SECURITY.md](SECURITY.md)).
- Cut releases: the release workflow builds, signs and publishes; a
  maintainer publishes the GitHub release that starts it.

## Areas

| Area | Paths |
| --- | --- |
| Format and cryptography | `spec/`, `pkg/kem`, `pkg/rwp`, `pkg/sig` |
| Migration | `pkg/migrate`, `pkg/pgp`, `pkg/agex` |
| Scanning | `pkg/scan`, `pkg/netscan`, `pkg/cloudscan`, `pkg/libscan`, `pkg/misuse`, `internal/scanbench` |
| Control plane | `server/`, `agent/`, `ee/` |
| SDKs | `sdk/` |
| Releases and CI | `.github/`, `scripts/`, `install.sh`, `deploy/`, `ci/` |
