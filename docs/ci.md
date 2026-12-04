# CI integration

Fail a build when new critical cryptography appears, and see findings in
GitHub code scanning:

```yaml
name: Crypto inventory
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  rewrap:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with: { go-version: stable }
      - run: go install github.com/miteshpant/rewrap/cmd/rewrap@latest
      - run: rewrap scan . --format sarif -o rewrap.sarif --fail-on critical
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with: { sarif_file: rewrap.sarif }
```

Exit codes: `0` success, `1` error, `2` usage error, `3` the `--fail-on`
threshold was reached.
