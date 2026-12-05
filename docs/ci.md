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
      - uses: actions/checkout@v4
      - uses: miteshpant/rewrap@v0.1.0
        with:
          fail-on: critical
          comment: true
```

| Input | Default | Meaning |
| --- | --- | --- |
| `path` | `.` | Directory, `s3://…`, `tls://host`, or a database URL |
| `fail-on` | (none) | Fail when a finding reaches `critical`, `high`, `medium` or `low` |
| `secrecy-years` | `10` | Confidentiality horizon; 10+ makes quantum-vulnerable findings critical |
| `upload-sarif` | `true` | Send results to code scanning (`security-events: write`) |
| `comment` | `false` | Post or update one summary comment on pull requests (`pull-requests: write`) |
| `version` | the action's tag | Release to download; anything that is not a release tag builds from source |

Outputs: `score`, `findings`, `quantum-vulnerable`, `sarif-file`, `report-file`.
The action downloads the matching release binary (checksum verified) and falls
back to building from source. Supported on Linux and macOS runners.

## Any CI system

```bash
go install github.com/miteshpant/rewrap/cmd/rewrap@latest
rewrap scan . --format sarif -o rewrap.sarif --fail-on critical
rewrap scan . --format markdown -o rewrap.md   # human-readable summary
```

Exit codes: `0` success, `1` error, `2` usage error, `3` the `--fail-on`
threshold was reached.
