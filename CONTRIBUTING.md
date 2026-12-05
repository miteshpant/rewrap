# Contributing

Thanks for helping. Rewrap is built test-first: every change comes with a
test that failed before it.

## Setup

```bash
git clone https://github.com/miteshpant/rewrap && cd rewrap
make test        # unit tests with the race detector
make lint        # gofmt + go vet
make demo        # build the CLI and run the end-to-end demo
```

Go 1.26 or newer is required.

## Ground rules

- **No home-made cryptography.** Use standard-library or well-reviewed
  primitives only. Format changes go through `spec/` first.
- **Never lose data.** Anything that rewrites user data must verify the new
  object before replacing the old one, and must leave the original untouched
  on failure. Add a test for the failure path.
- **Detectors must be safe on hostile input.** They run on arbitrary files;
  add a test with malformed input for every new parser.
- Keep the CLI output and reports honest: say what was checked and what was not.

## Where to start

- Issues labelled
  [`good first issue`](https://github.com/miteshpant/rewrap/labels/good%20first%20issue)
  are small and self-contained.
- **Benchmark samples** are a good first contribution: a file that
  `rewrap scan` gets wrong (missed, misread or falsely flagged), added to
  `internal/scanbench` with its correct label. See
  [docs/benchmark.md](docs/benchmark.md).
- **Code scanning rules** for a library or language we miss, in
  `pkg/scan/code.go`, with a positive and a negative test.
- If you want to become a maintainer, see [GOVERNANCE.md](GOVERNANCE.md).

## Pull requests

1. Open an issue first for anything larger than a bug fix.
2. Keep each PR focused; include tests and update `README.md` if behaviour changes.
3. Sign the [CLA](./CLA.md) by stating in the PR description:
   "I have read and agree to the Rewrap CLA."

## Licenses

Code under `server/`, `agent/`, `ee/` (except `ee/hsm/`), `cmd/rewrap-server/`
and `cmd/rewrap-agent/` is AGPL-3.0; everything else is Apache-2.0
(see [LICENSING.md](./LICENSING.md)). Apache-2.0 code must not import
AGPL-3.0 code.
