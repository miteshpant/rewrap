# Three binaries

Rewrap comes as three command-line binaries built from one source tree, so a
security team can approve the part that only reads on its own, and deploy
the part that holds keys to fewer machines.

| Binary | What it does | What it may touch |
| --- | --- | --- |
| `rewrap-scanner` | Finds and rates cryptography: files and S3, databases, code, TLS and SSH endpoints, cloud accounts, Kubernetes, Windows, traffic logs, libraries in software | Reads only. Writes its own report. Holds no keys. |
| `rewrap-remediator` | Upgrades it: re-encrypts files, reissues certificates, prints server settings, signs | The keys you give it, and write access to what it upgrades |
| `rewrap` | Every command of both, plus planning (`board`, `owners`, `tickets`), `up`, `demo` and `index` | Everything above |

`rewrap` stays the all-in-one binary for individual users, demos and existing
scripts: no command changes. A finder that lists what needs scanning
(`rewrap-finder`) is planned; until it ships, the scanner takes a source list
you write or export ([spec/SOURCES-v1.md](https://github.com/miteshpant/rewrap/blob/main/spec/SOURCES-v1.md)).

## Commands in each

| | `rewrap-scanner` | `rewrap-remediator` | `rewrap` |
| --- | :---: | :---: | :---: |
| `scan`, `report`, `import-cbom`, `libs`, `misuse` (report only) | yes | no | yes |
| `aws`, `azure`, `gcp`, `k8s`, `windows`, `traffic` | yes | no | yes |
| `plan`, `migrate`, `pgp`, `age`, `cms`, `cert`, `remediate` | no | yes | yes |
| `keygen`, `keys`, `encrypt`, `decrypt`, `sign` | no | yes | yes |
| `version`, `inspect`, `verify`, `policies`, `pqcheck` | yes | yes | yes |
| `misuse --fix` | no | no | yes |
| `board`, `owners`, `tickets`, `up`, `demo`, `index` | no | no | yes |

A command that belongs to another binary is refused as unknown, with that
binary's help.

## The boundary is checked, not promised

On every change, CI (`make split`):

- runs each binary's tests, which check that it has exactly its own commands
  and that `rewrap-scanner misuse` cannot rewrite code;
- fails if `rewrap-scanner` links any package that re-encrypts or replaces
  data (`pkg/migrate`, `pkg/agex`, `pkg/cmsx`, `pkg/zipx`), reissues
  certificates (`pkg/certlife`), wraps keys with a KMS or HSM (`pkg/kms`,
  `ee/`), creates OpenPGP keys (`pkg/pgp`) or writes tickets
  (`pkg/tickets`) (`scripts/check-split.sh`).

The scanner's cloud inventory gets its read-only tokens from
`pkg/cloudauth`, which holds no keys.

## Getting them

Each release has an archive per binary and platform, built reproducibly and
signed like the rest:

```
rewrap_<version>_<os>_<arch>             rewrap, rewrap-server, rewrap-agent
rewrap-scanner_<version>_<os>_<arch>     rewrap-scanner
rewrap-remediator_<version>_<os>_<arch>  rewrap-remediator
```

From source:

```bash
go build -tags rewrap_scanner -o rewrap-scanner ./cmd/rewrap
```

```bash
go build -tags rewrap_remediator -o rewrap-remediator ./cmd/rewrap
```

`make build` builds all three into `bin/`. Linux packages, the Homebrew
formula, the Windows installer and container images still carry the
all-in-one `rewrap` only.

## Scanning a source list

```bash
rewrap-scanner scan --sources sources.json -o report.html
```

Each source is scanned by its type; findings carry the source's `id` and
`system` as the `source_id` and `system` labels. A source the command does
not scan yet (for example an `aws` account, which `rewrap-scanner aws`
scans) is listed in the report's errors with the command to use, so the
result is never marked complete when part of the list was skipped. Database
passwords are named by reference (`"credential": "env:PAYROLL_DB_PASSWORD"`)
and never appear in the list, the report or an error.
