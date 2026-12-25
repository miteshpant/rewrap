# CI integration

## GitHub Action

```yaml
name: Crypto inventory
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
  pull-requests: write
jobs:
  rewrap:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      # Pin the commit of a release (v0.2.0 or later; v0.1.0 has no Action)
      - uses: miteshpant/rewrap@7d3d740532c4e5f6d9a7afca29329c7da0de925e # v0.9.5
        with:
          version: v0.9.5        # the release that commit belongs to
          fail-on: critical
          comment: true
```

The action only reads. From v0.8.2 it installs the read-only
`rewrap-scanner` ([Separate programs](binaries.md)): no keys, and no command that
changes data or code. Earlier releases install the all-in-one `rewrap` and
run the same scan.

| Input | Default | Meaning |
| --- | --- | --- |
| `path` | `.` | Directory, `s3://…`, `tls://host`, or a database URL |
| `fail-on` | (none) | Fail when a finding reaches `critical`, `high`, `medium` or `low` |
| `secrecy-years` | `10` | Confidentiality horizon; 10+ makes quantum-vulnerable findings critical |
| `upload-sarif` | `true` | Send results to code scanning (`security-events: write`) |
| `comment` | `false` | Post or update one summary comment on pull requests (`pull-requests: write`) |
| `version` | the action's tag | Release to download; anything that is not a release tag builds from source |

Outputs: `score`, `findings`, `quantum-vulnerable`, `sarif-file`, `report-file`.
Pin the action by commit SHA, as for any action: a tag can be moved by whoever
controls the repository, a commit cannot. With a SHA, set `version` to the
matching release tag, or the action builds from source.

The action downloads the release binary only if it can verify where it came
from: with the GitHub build attestation (`gh attestation verify`, available on
GitHub-hosted runners, using the job's token), checking that the archive was
built by this repository's release workflow at that exact tag; or, if `gh` is
missing, with `cosign` against the Sigstore signature on `SHA256SUMS`. If the
check fails the step fails. If neither tool is available it builds from
source instead; it never installs a binary checked only against a checksum
downloaded from the same place. Supported on Linux and macOS runners.

## GitLab CI and pre-commit

See [Integrations](integrations.md) for the GitLab CI template and the
pre-commit hooks.

## Any CI system

```bash
curl -fsSL https://miteshpant.github.io/rewrap/install.sh | sh   # or: go install github.com/miteshpant/rewrap/cmd/rewrap@latest
rewrap scan . --format sarif -o rewrap.sarif --fail-on critical
rewrap scan . --format markdown -o rewrap.md   # human-readable summary
```

SARIF paths are relative to the root of the git repository the scanned
folder is in (scanning `./services/api` still gives
`services/api/main.go`), so code scanning places every result on the right
file; outside a repository they are relative to the scanned folder. A source
file with several findings gives one SARIF result per line.

Exit codes: `0` success, `1` error, `2` usage error, `3` the `--fail-on`
threshold was reached.
